"""Offline Windows path fixtures, objdump staging and process startup checks."""
from hashlib import sha256
import json
import math
import ntpath
from pathlib import Path, PureWindowsPath
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import exs_cli as cli
from c2re.firmware import Firmware


class SourcePaths(unittest.TestCase):
    def setUp(self):
        # Virtual filesystem. Z: and the share have exactly the same files.
        files = {}

        class Source(PureWindowsPath):
            def resolve(self, strict=False):
                return share.joinpath(*self.parts[1:]) if self.drive == "Z:" else self

            def is_file(self):
                return self.resolve() in files

            def glob(self, pattern):
                return (p for p in files if p.parent == self and p.match(pattern))

            def read_bytes(self):
                return files[self.resolve()]

        share = Source(r"\\server\project")
        self.root = share
        self.harness = share / "edition"
        self.alias = Source(r"Z:\edition\exs_cli.py")
        for name in ("exs_cli.py", "VERSION", "ghidra/C2ReExport.java",
                     "c2re/model.py", "c2re/run.ps1"):
            files[self.harness / name] = name.encode()
        self.files = files
        self.enterContext(patch.multiple(cli, Path=Source, HARNESS=self.harness))
        self.enterContext(patch.object(cli.os.path, "relpath", ntpath.relpath))

    def hashes(self, root, entry):
        with patch.multiple(cli, ROOT=root, __file__=str(entry)):
            return cli.source_hashes()

    def test_drive_alias_and_unc_have_identical_relative_keys_and_digests(self):
        expected = {str(p.relative_to(self.root)): sha256(data).hexdigest()
                    for p, data in self.files.items()}
        self.assertEqual(self.hashes(self.root, self.harness / "exs_cli.py"), expected)
        self.assertEqual(self.hashes(self.root, self.alias), expected)

    def test_workspace_on_another_mount_keeps_all_sources(self):
        root = cli.Path(r"D:\workspace")
        self.files[root / "scripts/re_tools.py"] = b"workspace script"
        hashes = self.hashes(root, self.alias)
        self.assertEqual(hashes, self.hashes(root, self.harness / "exs_cli.py"))
        expected = {str(p.relative_to(root) if p.is_relative_to(root) else p): sha256(data).hexdigest()
                    for p, data in self.files.items()}
        self.assertEqual(hashes, expected)


class WindowsDrives(unittest.TestCase):
    def test_share_and_local_drive_prefixes(self):
        for path in (r"\\server\project\range.bin", r"\\?\UNC\server\project\range.bin"):
            self.assertTrue(cli.is_unc(PureWindowsPath(path)), path)
        for path in (r"C:\range.bin", r"\\?\C:\range.bin", r"\\.\C:\range.bin"):
            self.assertFalse(cli.is_unc(PureWindowsPath(path)), path)


class OutputTest(unittest.TestCase):
    def setUp(self):
        self.out = cli.ROOT / "tmp/re-tools" / ("path-test-" + uuid4().hex)
        self.out.mkdir(parents=True)
        self.report = {}


class ObjdumpPaths(OutputTest):
    def setUp(self):
        super().setUp()
        self.data = bytes.fromhex("05 00 5f bc 01 00 00 00") * 12
        self.args = SimpleNamespace(region="custom", start=0x53000, size=32,
                                    entries=[0x53000], java_home=None, timeout=30)
        fw = Firmware("custom", self.out / "sample", self.data, self.data, self.args.start)
        self.enterContext(patch.object(cli, "selected", return_value=fw))
        # Model only this output directory as UNC. Staging and cleanup use real files.
        self.enterContext(patch.object(cli, "is_unc",
                                       side_effect=lambda p: Path(p).is_relative_to(self.out)))
        self.inputs = []
        self.run = cli.run_process

    def observe(self, argv, out, stem, report, *, timeout):
        self.assertEqual(out, self.out)
        self.assertEqual(timeout, 30)
        self.assertIn("--adjust-vma=0x53000", argv)
        self.assertIn("sparc:sparclite", argv)
        self.assertIn("-EB", argv)
        raw = Path(argv[-1])
        self.assertFalse(str(raw).startswith("\\\\"))
        self.inputs.append((raw, raw.read_bytes()))

    def check_artifacts(self, name, size):
        raw = self.out / name
        self.assertEqual(raw.read_bytes(), self.data[:size])
        self.assertEqual(len(self.inputs), 1)
        staged, data = self.inputs[0]
        self.assertEqual(data, self.data[:size])
        stem = "objdump" if name == "range.bin" else "00053000.objdump"
        self.assertEqual(self.report["staged_inputs"][stem],
                         {"artifact": name, "sha256": sha256(self.data[:size]).hexdigest()})
        self.assertNotEqual(staged, raw, "objdump received the UNC-incompatible argument")
        self.assertFalse(staged.exists(), "staged binary leaked")

    def test_disassembly_stages_exact_bytes_and_retains_listing(self):
        def decode(*args, **kwargs):
            self.observe(*args, **kwargs)
            return self.run(*args, **kwargs)

        if not (cli.BCC / "sparc-gaisler-elf-objdump.exe").is_file():
            self.skipTest("SPARClite objdump is unavailable")
        with patch.object(cli, "run_process", decode):
            cli.disasm(self.args, self.out, self.report)
        listing = (self.out / "range.asm").read_text(encoding="utf-8")
        self.assertRegex(listing, r"53000:\s+05 00 5f bc\s+sethi")
        self.assertIn("nop", listing)
        self.assertEqual(self.report["processes"][0]["returncode"], 0)
        self.check_artifacts("range.bin", 32)

    def test_tool_error_cleans_staging_and_keeps_raw(self):
        def reject(*args, **kwargs):
            self.observe(*args, **kwargs)
            raise RuntimeError("decoder failed")

        with patch.object(cli, "run_process", reject), self.assertRaisesRegex(RuntimeError, "decoder failed"):
            cli.disasm(self.args, self.out, self.report)
        self.assertFalse((self.out / "range.asm").exists())
        self.check_artifacts("range.bin", 32)

    def test_ghidra_entry_prefix_uses_local_objdump_input(self):
        # Stub both tools. The CLI must still validate the export files and
        # request an independent decode of the correct 64-byte entry prefix.
        for name in ("Ghidra/application.properties", "support/analyzeHeadless.bat"):
            file = self.out / name
            file.parent.mkdir()
            file.write_bytes(b"fixture")

        def export(argv, out, stem, report, *, timeout):
            if stem == "headless":
                result = dict(success=True, base=0x53000, payload_sha256=sha256(self.data).hexdigest(),
                              functions=[dict(entry="0x53000", success=True)])
                (out / "export.json").write_text(json.dumps(result))
                (out / "00053000.asm").write_bytes(b"listing")
                (out / "00053000.c").write_bytes(b"source")
            else:
                self.assertEqual(stem, "00053000.objdump")
                self.observe(argv, out, stem, report, timeout=timeout)
                return "listing"

        with patch.multiple(cli, ROOT=self.out, GHIDRA=self.out,
                            java_home=lambda _: self.out, run_process=export):
            cli.ghidra(self.args, self.out, self.report)
        self.assertFalse((Path(self.report["ghidra"]["cache"]) / "runner.lock").exists())
        self.check_artifacts("00053000.bin", 64)


class StartupTests(OutputTest):
    def run_child(self, code, startup_timeout=10):
        return cli.run_process([sys.executable, "-B", "-u", "-c", code], self.out, "startup",
                               self.report, timeout=0.1, ready_file=self.out / "ready",
                               startup_timeout=startup_timeout)

    def test_reject_stale_marker_and_invalid_startup_limits(self):
        for limit in (0, -1, float("inf"), float("nan")):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.run_child("pass", startup_timeout=limit)
        (self.out / "ready").touch()
        with self.assertRaises(ValueError):
            self.run_child("pass")
        self.assertNotIn("processes", self.report)

    def test_no_readiness_before_startup_deadline(self):
        with self.assertRaises(RuntimeError):
            self.run_child("import time; time.sleep(20)", startup_timeout=0.2)
        event, = self.report["processes"]
        self.assertTrue(event["startup_timed_out"])
        self.assertFalse(event.get("timed_out"))
        self.assertEqual(event["startup_timeout_seconds"], 0.2)
        self.assertNotIn("ready_seconds", event)
        self.assertNotEqual(event["returncode"], 0)

    def test_exit_zero_before_readiness_is_failure(self):
        with self.assertRaises(RuntimeError):
            self.run_child("print('early exit')")
        event, = self.report["processes"]
        self.assertEqual(event["returncode"], 0)
        self.assertTrue(event["exited_before_ready"])
        self.assertFalse(event.get("startup_timed_out"))
        self.assertNotIn("ready_seconds", event)
        self.assertIn("early exit", (self.out / "startup.log").read_text())

    def test_delayed_descendant_signals_before_execution_timeout(self):
        ready, late = self.out / "ready", self.out / "survived"
        child = (f"import time; time.sleep(0.25); print('ready'); open({str(ready)!r},'x').close(); "
                 f"time.sleep(0.6); open({str(late)!r},'x').close()")
        parent = (f"import subprocess,sys,time; subprocess.Popen([sys.executable,'-B','-u','-c',{child!r}]); "
                  "time.sleep(20)")
        with self.assertRaises(RuntimeError):
            self.run_child(parent)
        event, = self.report["processes"]
        self.assertTrue(ready.is_file(), "Cannot check tree cleanup before descendant startup")
        self.assertIn("ready", (self.out / "startup.log").read_text())
        self.assertTrue(event["timed_out"])
        self.assertFalse(event.get("startup_timed_out"))
        self.assertGreaterEqual(event["ready_seconds"], 0.24)
        self.assertGreaterEqual(event["elapsed_seconds"] - event["ready_seconds"], 0.09)
        time.sleep(0.65)
        self.assertFalse(late.exists(), "Descendant survived the execution timeout")


class ProbeBudgets(unittest.TestCase):
    def test_remote_discovery_has_its_own_bounded_watchdog(self):
        local = PureWindowsPath(r"C:\workspace")
        remote = PureWindowsPath(r"\\server\project")
        for root, harness in ((local, local), (remote, remote), (local, remote), (remote, local)):
            with self.subTest(root=root, harness=harness), patch.multiple(
                    cli, ROOT=root, HARNESS=harness), patch.object(
                    cli, "run_process", side_effect=["", '{"contract_passed":true}']) as run:
                cli.probes(local / "out", {})
                discovery, native = run.call_args_list
                self.assertEqual(discovery.args[2], "contract-tests")
                self.assertIn("discover", discovery.args[0])
                self.assertIn("test_*.py", discovery.args[0])
                self.assertEqual(native.args[2], "native-probes")
                self.assertEqual(native.kwargs["timeout"], 30)
                limit = discovery.kwargs["timeout"]
                self.assertTrue(math.isfinite(limit))
                if remote in (root, harness):
                    self.assertGreater(limit, 60)
                else:
                    self.assertEqual(limit, 60)


if __name__ == "__main__":
    unittest.main()
