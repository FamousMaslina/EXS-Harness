"""EXP1 recognition with simulated file services and no programming."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


HERE = Path(__file__).resolve()
# Full 3.8 analysis/f810-xd-exs/probe.json, entire ordered cases array.
CASES = "0226f962396e5ec2b2513dee14a361851068b6477026e3a2824f491469c40465"
EXP1 = "7b6c05a2adadefc3aea274bf927088f9bffc60793a8799f0d32dde142d4db1b7"


def read_only(event, args):
    if event == "open" and (args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT |
                                       os.O_TRUNC | os.O_APPEND)
                            or "fpupdate.dat" in str(args[0]).lower()
                            or str(args[0]).lower().endswith("probe.json")):
        raise AssertionError("Unexpected host file access")


def worker():
    sys.addaudithook(read_only)
    sys.path.insert(0, str(HERE.parents[1]))
    from c2re.f810 import Image
    from c2re.f810_confirm import Probe, recognition

    image = Image()
    # Challenge the existing flash guard directly, without running flash code.
    probe = Probe(image)
    for pc in (0x800acef4, 0x800ad110, 0x8013d7ac):
        try:
            probe.service(pc, (0, 0, 0, 0))
        except AssertionError as error:
            assert "flash" in str(error)
        else:
            raise AssertionError(f"Unguarded flash entry {pc:#x}")
    probe.verify_untouched()
    rows = recognition(image)
    assert isinstance(rows, list) and all(isinstance(row, dict) for row in rows)
    assert sha256(image.data).hexdigest() == (
        "a82afc56eaaecf7b416b09cc760c157d396829932ecc2722e6c6bbe9b3ef36b7")
    print(json.dumps(rows))


class Recognition(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run([sys.executable, "-B", str(HERE), "--worker"],
                             timeout=150, capture_output=True)
        if run.returncode or run.stderr:
            raise AssertionError(run.stderr.decode(errors="replace"))
        cls.rows = json.loads(run.stdout)

    def test_exact_record_and_no_flash(self):
        self.assertEqual(len(self.rows), 22)
        for r in self.rows:
            self.assertEqual((r["reads"], r["erased"], r["programs"]), (0, [], {}))
        self.assertEqual(sha256(json.dumps(self.rows, sort_keys=True).encode()).hexdigest(),
                         CASES)

    def test_identity_gates_and_default_cancel(self):
        self.assertEqual([r["derived"] for r in self.rows[:6]],
                         ["0741", "0742", "0743", "9384", "0000", "9999"])
        for r in self.rows[:6]:
            self.assertEqual(r["sha256"], EXP1)
            self.assertEqual(r["gate"], "0x608")
            self.assertEqual(r["screen"]["versions"], [":VER. 1.00", ":VER. 1.01"])
            self.assertEqual(r["screen"]["highlight"], list(range(23, 31)))
            self.assertEqual(r["result"], ["ui", "0x602"])
        self.assertEqual([r["gate"] for r in self.rows[6:18]],
                         ["0x608", "0x606", "0x608", "0x606", "0x606", "0x606",
                          "0x608", "0x606", "0x604", "0x606", "0x608", "0x605"])
        self.assertEqual(self.rows[15]["header_status"], 10)

    def test_missing_and_invalid_bodies(self):
        invalid = self.rows[18:]
        self.assertEqual([r["name"] for r in invalid], ["absent"] + ["padded"] * 3)
        self.assertEqual([r["payload_error"] for r in invalid], [3, 5, 5, 5])
        for r in invalid:
            self.assertEqual(r["gate"], "0x608")
            self.assertEqual(r["result"], ["ui", "0x607"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    else:
        unittest.main()
