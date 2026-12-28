"""Opt-in Full ST20-C1 tests for USER 1.030. The stock traces stop before serial I/O."""
import csv
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
FULL = HERE.parents[1] if HERE.parent.name == "checks" else ROOT / "exsharness-full"
sys.path.insert(0, str(FULL))
EVIDENCE = ROOT / "analysis" / "c720uz-hidden"


def evidence(name, digest):
    raw = (EVIDENCE / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Unexpected USER 1.030 reference data in {name}")
    return raw.decode("utf-8")


class ExposureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = evidence("sweep.csv", "22a98c689e5117b64fb090bdc2c9dfbfafc7917847bd89d4b8c58a5409e47e18")
        cls.sweep = list(csv.DictReader(source.splitlines()))
        cls.traces = json.loads(evidence(
            "replay.json", "87174206acfff48237660c39cab0236fdc67a8c158d6762787bbbb4fd316a5ee"
        ))

    def setUp(self):
        from c2re.c720_exposure import Exposure
        self.camera = Exposure()

    def test_both_converters_and_numeric_reporting(self):
        self.assertEqual([int(row["Sv"]) for row in self.sweep], list(range(939, 2647)))
        for row in self.sweep:
            sv = int(row["Sv"])
            expected = tuple(int(row[k]) for k in ("still_code", "other_code", "stock_numeric_ISO"))
            self.assertEqual(self.camera.convert(sv), expected, f"Sv {sv}")

    def check_trial(self, reference, **options):
        result = self.camera.trial(reference["sv"], **options)
        for key in ("sv", "applied", "tv", "zoom", "av", "display", "timing", "mask",
                    "packed", "still", "other"):
            self.assertEqual(result[key], reference[key], key)
        self.assertEqual(list(result["fields"]), reference["fields"])
        packet = bytes.fromhex(result["packed"])
        self.assertEqual(int.from_bytes(packet[2:4], "little") & 1023, result["still"])

    def test_auto_then_fixed_then_auto_again(self):
        rows = self.traces["rows"]
        self.assertEqual(len(rows), 36)
        for ref in [*rows, rows[0]]:
            with self.subTest(sv=ref["sv"]):
                self.check_trial(ref)

    def test_solved_exposure_and_both_command_payloads(self):
        rows = self.traces["extra"]
        self.assertEqual(len(rows), 240)
        for ref in rows:
            # The trace records applied Av. A request of 768 hit 780 wide and 904 tele.
            requested = 768 if ref["av"] in (780, 904) else ref["av"]
            options = dict(zoom=ref["zoom"], tv=ref["tv"], av=requested)
            with self.subTest(sv=ref["sv"], **options):
                self.check_trial(ref, **options)

    def test_invalid_inputs(self):
        for sv in (938, 2647):
            with self.subTest(convert=sv), self.assertRaises(ValueError):
                self.camera.convert(sv)
        for sv, zoom in ((-1, 1), (2647, 46), (1706, 0), (1706, 47)):
            with self.subTest(sv=sv, zoom=zoom), self.assertRaises(ValueError):
                self.camera.trial(sv, zoom=zoom)


if __name__ == "__main__":
    unittest.main()
