"""Exercise CLI subprocess failure, wall timeout and artifact preservation."""
import contextlib
import io
from pathlib import Path
import sys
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

    def test_reject_output_inside_frozen_folder(self):
        out = HARNESS / ("invalid-out-" + uuid4().hex)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main(["--out", str(out), "verify"])
        self.assertEqual(caught.exception.code, 2)
        self.assertFalse(out.exists())

    def test_reject_output_inside_other_variant(self):
        other = ROOT / "exsharness-full"
        out = other / ("invalid-out-" + uuid4().hex)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main(["--out", str(out), "verify"])
        self.assertEqual(caught.exception.code, 2)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
