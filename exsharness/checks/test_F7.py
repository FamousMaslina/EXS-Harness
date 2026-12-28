"""Opt-in F810 sensitivity boundary at code 7. Both editions."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


HERE = Path(__file__).resolve()
if HERE.parent.name == "checks":
    sys.path.insert(0, str(HERE.parents[1]))


class Thresholds(unittest.TestCase):
    def test_paired_transitions(self):
        worker = subprocess.run([sys.executable, "-B", str(HERE), "--thresholds"],
                                timeout=30, capture_output=True)
        self.assertEqual(worker.returncode, 0, worker.stderr.decode(errors="replace"))
        self.assertEqual(worker.stderr, b"")
        rows = json.loads(worker.stdout)
        expected = {"5-6": (1, 17), "6-7": (0, 12), "7-6": (0, 12), "7-7": (1, 13)}
        self.assertEqual(set(rows), set(expected))
        for key, (value, steps) in expected.items():
            row = rows[key]
            self.assertEqual((row["entry"], row["stop"]), ("0x80174ca0", "0x81fff000"))
            self.assertEqual(row["registers"]["v0"], hex(value))
            self.assertEqual(row["registers"]["sp"], "0xffffffff81efff00")
            self.assertEqual(row["instructions"], steps)
            self.assertTrue(row["workarounds"]["MIPS sparse return"])
            self.assertNotIn("MIPS stale stop PC", row["workarounds"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--thresholds"]:
        from c2re.f810_extra import thresholds

        print(json.dumps(thresholds()))
    else:
        unittest.main()
