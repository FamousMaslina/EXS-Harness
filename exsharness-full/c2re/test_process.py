"""Exercise CLI subprocess failure, wall timeout and artifact preservation."""
import contextlib
from hashlib import sha256
import io
import json
from pathlib import Path
import sys
import subprocess
import time
from uuid import uuid4
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from exs_cli import HARNESS, ROOT, main, run_process


class ProcessTests(unittest.TestCase):
    def setUp(self):
        parent = ROOT / "tmp/re-tools"
        parent.mkdir(parents=True, exist_ok=True)
        # tempfile's mode=0700 ACLs are inaccessible under this Windows sandbox.
        # Keep test logs as research artifacts, using normal inherited ACLs.
        self.out = parent / ("process-test-" + uuid4().hex)
        self.out.mkdir()

    def test_nonzero_exit_keeps_diagnostic(self):
        report = {}
        with self.assertRaises(RuntimeError):
            run_process([sys.executable, "-c", "print('failure evidence'); raise SystemExit(7)"],
                        self.out, "nonzero", report, timeout=5)
        self.assertEqual(report["processes"][0]["returncode"], 7)
        self.assertIn("failure evidence", (self.out / "nonzero.log").read_text())

    def test_wall_timeout_is_failure(self):
        report = {}
        ready = self.out / "child-ready"
        child = (f"import time; print('started'); open({str(ready)!r},'x').close(); "
                 "time.sleep(60)")
        with self.assertRaises(RuntimeError):
            run_process([sys.executable, "-u", "-c", child], self.out, "timeout", report,
                        timeout=0.1, ready_file=ready, startup_timeout=10)
        self.assertIn("ready_seconds", report["processes"][0])
        self.assertTrue(report["processes"][0]["timed_out"])
        self.assertIn("started", (self.out / "timeout.log").read_text())

    def test_timeout_also_terminates_descendant(self):
        ready = self.out / "descendant-ready"
        late = self.out / "descendant-survived"
        child = (f"from pathlib import Path; import time; Path({str(ready)!r}).write_text('ready'); "
                 f"time.sleep(1.5); Path({str(late)!r}).write_text('survived')")
        parent = (f"import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',{child!r}]); "
                  "print('spawned',flush=True); time.sleep(60)")
        report = {}
        with self.assertRaises(RuntimeError):
            run_process([sys.executable, "-u", "-c", parent], self.out, "tree", report,
                        timeout=0.6, ready_file=ready, startup_timeout=10)
        self.assertTrue(ready.is_file(), "Descendant did not start; cannot validate cleanup")
        self.assertTrue(report["processes"][0]["timed_out"])
        self.assertIn("ready_seconds", report["processes"][0])
        time.sleep(1.1)
        self.assertFalse(late.exists(), "Descendant survived the owned process-tree timeout")

    def test_invalid_range_writes_failed_report(self):
        out = self.out / "invalid"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = main(["--out", str(out), "disasm", "--region", "global", "--start", "0", "--size", "4"])
        self.assertEqual(result, 1)
        self.assertIn('"status": "failed"', (out / "report.json").read_text())

    def test_synthetic_board_honors_requested_row(self):
        for row, expected_exit in ((9, 0), (99, 1)):
            out = self.out / f"row-{row}"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = main(["--out", str(out), "board", "--region", "global", "--row", str(row)])
            self.assertEqual(code, expected_exit)
            if code == 0:
                report = json.loads((out / "report.json").read_bytes())["board"]
                self.assertEqual(report["input"]["row"], row)
                self.assertEqual(report["regions"][0]["board"]["commands"][0]["address"], [0, row, 0])
            else:
                self.assertIn("Row 99 outside 16-page image", (out / "board-checks.log").read_text())

    def test_reject_output_inside_frozen_folder(self):
        for folder in (HARNESS, ROOT / "exsharness"):
            out = folder / ("invalid-out-" + uuid4().hex)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                main(["--out", str(out), "verify"])
            self.assertEqual(caught.exception.code, 2)
            self.assertFalse(out.exists())

    def test_reject_output_inside_other_variant(self):
        other = ROOT / "exsharness"
        out = other / ("invalid-out-" + uuid4().hex)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main(["--out", str(out), "verify"])
        self.assertEqual(caught.exception.code, 2)
        self.assertFalse(out.exists())

    def test_external_card_path_from_outside_workspace(self):
        card = self.out / "card with spaces.raw"
        raw = bytes((i * 17 + (i // 528) * 31) & 255 for i in range(3 * 528))
        card.write_bytes(raw)
        try:
            for kind, argument in (("relative", card.name), ("absolute", str(card))):
                out = self.out / kind
                result = subprocess.run(
                    [sys.executable, "-B", str(HARNESS / "exs_cli.py"), "--out", str(out),
                     "board", "--region", "global", "--card", argument, "--row", "1"],
                    cwd=self.out, capture_output=True, text=True, timeout=70)
                (self.out / f"{kind}-cli.log").write_text(result.stdout + result.stderr)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                report = json.loads((out / "report.json").read_bytes())
                self.assertEqual(report["board"]["input"]["raw_sha256"], sha256(raw).hexdigest())
                self.assertEqual(report["board"]["input"]["row"], 1)
                argv = report["processes"][0]["argv"]
                self.assertEqual(argv[argv.index("--card") + 1], str(card.resolve()))
                self.assertEqual(card.read_bytes(), raw)
        finally:
            card.unlink()


if __name__ == "__main__":
    unittest.main()
