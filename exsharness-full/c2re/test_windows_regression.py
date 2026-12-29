"""Extended Windows names, retained decoder inputs and startup deadlines."""
import contextlib
from hashlib import sha256
import io
import os
from pathlib import Path, PureWindowsPath
import sys
import time
import unittest
from unittest.mock import patch
from uuid import uuid4


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import exs_cli as cli

EDITION = "exsharness-full" if getattr(cli, "NAME", None) == "EXS-Harness Full" else "exsharness"


def extended_path(path):
    name = str(path)
    if name.startswith("\\\\?\\"):
        return name
    if name.startswith("\\\\"):
        return "\\\\?\\UNC\\" + name[2:]
    return "\\\\?\\" + name


class Fixture(unittest.TestCase):
    def setUp(self):
        self.out = cli.ROOT / "tmp/re-tools" / ("path-test-" + uuid4().hex)
        self.out.mkdir(parents=True)


class SourceAndOutput(Fixture):
    @unittest.skipUnless(os.name == "nt", "Windows extended paths")
    def test_extended_cli_keeps_relative_source_keys(self):
        normal = cli.source_hashes()
        with patch.object(cli, "__file__", extended_path(cli.HARNESS / "exs_cli.py")):
            extended = cli.source_hashes()
        self.assertEqual(normal.keys() - extended.keys(), set())
        self.assertEqual(extended, normal)

    @unittest.skipUnless(os.name == "nt", "Windows extended paths")
    def test_extended_output_cannot_enter_either_frozen_folder(self):
        for folder in ("exsharness", "exsharness-full"):
            with self.subTest(folder=folder):
                (self.out / folder).mkdir()
                target = self.out / folder / "test-output"
                with patch.multiple(cli, HARNESS=self.out / EDITION, ROOT=self.out,
                                    source_hashes=lambda: {}, verify=lambda *_: None), \
                        contextlib.redirect_stderr(io.StringIO()), \
                        self.assertRaises(SystemExit) as result:
                    cli.main(["--out", extended_path(target), "verify"])
                self.assertEqual(result.exception.code, 2)
                self.assertFalse(target.exists())

    def test_extended_unc_frozen_folder_stops_before_mkdir(self):
        class FakeShare(PureWindowsPath):
            def resolve(self, strict=False):
                return self

            def mkdir(self, *args, **kwargs):
                raise AssertionError(f"attempted output creation under frozen share {self}")

        root = FakeShare(r"\\sample\workspace")
        for folder in ("exsharness", "exsharness-full"):
            target = FakeShare(r"\\?\UNC\sample\workspace") / folder / "test-output"
            with self.subTest(folder=folder), patch.multiple(
                    cli, Path=FakeShare, ROOT=root, HARNESS=root / EDITION):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                    cli.main(["--out", str(target), "verify"])
                self.assertEqual(result.exception.code, 2)


class Staging(Fixture):
    def setUp(self):
        super().setUp()
        self.stage = self.out / "temp"
        self.stage.mkdir()
        self.raw = self.out / "range.bin"
        self.data = bytes.fromhex("01000000 01000000")
        self.report = {}
        self.enterContext(patch.object(cli.tempfile, "gettempdir", return_value=str(self.stage)))
        self.enterContext(patch.object(cli, "is_unc", side_effect=lambda path: path == self.raw))

    def invoke(self, changed):
        def decoder(argv, *args, **kwargs):
            staged = Path(argv[-1])
            self.assertEqual(staged.parent, self.stage)
            self.assertEqual(staged.read_bytes(), self.data)
            self.assertEqual(self.raw.read_bytes(), self.data)
            if changed:
                changed(staged).write_bytes(bytes(len(self.data)))
            return "listing"

        with patch.object(cli, "run_process", decoder):
            return cli.decode_prefix(self.raw, self.data, 0x53000, self.out, "objdump", self.report)

    def tearDown(self):
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_decoder_success_with_original_bytes(self):
        self.assertEqual(self.invoke(None), "listing")
        self.assertEqual(self.raw.read_bytes(), self.data)
        self.assertEqual(self.report["staged_inputs"]["objdump"]["sha256"], sha256(self.data).hexdigest())

    def test_decoder_success_after_staged_input_changed_is_rejected(self):
        with self.assertRaises(RuntimeError):
            self.invoke(lambda path: path)
        self.assertEqual(self.raw.read_bytes(), self.data)

    def test_decoder_success_after_retained_input_changed_is_rejected(self):
        with self.assertRaises(RuntimeError):
            self.invoke(lambda _: self.raw)


class Doctor(Fixture):
    def test_late_marker_observation_is_startup_timeout(self):
        # Model a single slow positive readiness lookup. Real child and watchdog.
        class Marker:
            def exists(self):
                return False

            def is_file(self):
                time.sleep(0.10)
                return True

        report = {}
        with self.assertRaises(RuntimeError):
            cli.run_process([sys.executable, "-B", "-c", "import time; time.sleep(5)"],
                            self.out, "late", report, timeout=0.15,
                            ready_file=Marker(), startup_timeout=0.05)
        event, = report["processes"]
        self.assertTrue(event.get("startup_timed_out"), event)
        self.assertFalse(event.get("timed_out"))
        self.assertNotIn("ready_seconds", event)
        self.assertNotEqual(event["returncode"], 0)

    def test_exact_discovery_and_native_limits(self):
        # Pure path operations only. No shares opened, no tools launched.
        local = PureWindowsPath(r"\\?\C:\workspace")
        share = PureWindowsPath(r"\\?\UNC\sample\workspace")
        for root, harness, seconds in ((local, local, 60), (local, share, 180), (share, local, 180)):
            with self.subTest(root=root, harness=harness), patch.multiple(
                    cli, ROOT=root, HARNESS=harness), patch.object(
                    cli, "run_process", side_effect=["", '{"contract_passed":true}']) as run:
                cli.probes(self.out, {})
                self.assertEqual([(call.args[2], call.kwargs["timeout"]) for call in run.call_args_list],
                                 [("contract-tests", seconds), ("native-probes", 30)])


if __name__ == "__main__":
    unittest.main()
