"""USER 1.030 type 7 driver and meter. No analog response or B3 UI inferred."""
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
sys.path.insert(0, str(HERE.parents[1]))


def reference(name, digest):
    raw = (ROOT / "analysis" / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Unexpected reference data in {name}")
    return json.loads(raw)


class LowGainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from c2re.c720_exposure import Exposure
        cls.camera = Exposure()
        cls.iso = reference("c720uz-v21-b3/iso.json",
                            "0e1c6a4524e82cca2e3d852a95a1faaca5d4ac7fe50b798d1d881ffd4b0dcc04")
        cls.gains = reference("c720uz-fast/results.json",
                              "f9862bb673c8cf05afb63ec1474f0adc6a5fb67cb4c1f64edec2f5e50d42c7ff")["gains"]

    def test_driver_access_order_and_fixed_exposure(self):
        # The B3 reference also exercised the menu override. Here Sv is supplied directly.
        self.assertFalse(self.iso["hardware"])
        rows = self.iso["steps"][:2] + self.iso["controls"][-4:]
        self.assertEqual([(r["zoom"], r["tv"], r["sv"]) for r in rows], [
            (z, tv, sv) for z, tv in ((1, 1536), (1, 2304), (46, 2304)) for sv in (947, 1194)
        ])
        for row in rows:
            sv = row["sv"]
            with self.subTest(sv=sv, zoom=row["zoom"], tv=row["tv"]):
                trace = next(r["io"] for r in self.gains if r["sv"] == sv)
                self.assertEqual(len(trace), 29)
                expected = [(pc, {"R": "read", "W": "write"}[op], addr, 4, val)
                            for pc, op, addr, val in trace]
                result = self.camera.serial(sv, zoom=row["zoom"], tv=row["tv"],
                                            av=768 if row["zoom"] == 1 else 1536)
                self.assertEqual(result["io"], expected)
                words = [value for _, op, addr, _, value in result["io"]
                         if op == "write" and addr == "0x20010184"]
                self.assertEqual(words, row["serial"])
                self.assertEqual(words, [0x1000, {947: 91, 1194: 290}[sv], 0x9025, 0x4924, 2])
                for key in ("applied", "tv", "av", "zoom", "timing", "packed", "still", "other"):
                    self.assertEqual(result[key], row[key], key)

    def test_unclipped_meter_and_zero_scene_floor(self):
        for bv, group in ((1500, "low_metering"), (0, "metering")):
            rows = [r for r in self.iso[group] if r["sv"] in (947, 1194) and r["index"] in (1, 15)]
            self.assertEqual(len(rows), 8)
            for mode in "PASM":
                with self.subTest(bv=bv, mode=mode):
                    pair = [self.camera.meter(sv, mode, bv=bv) for sv in (947, 1194)]
                    self.assertEqual(pair, [(r["tv"], r["sv"], r["av"]) for r in rows if r["mode"] == mode])
                    (tv50, _, av50), (tv100, _, av100) = pair
                    if bv:
                        # Tv or Av changes by 247/256 EV depending on the selected mode.
                        self.assertEqual((tv100 - tv50, av100 - av50),
                                         (247 if mode in "PA" else 0, 247 if mode == "S" else 0))
                    elif mode in "PA":
                        self.assertEqual((tv50, tv100), (256, 414))

    def test_reject_unsupported_sensitivity_mode_and_scene(self):
        with self.assertRaises(ValueError):
            self.camera.serial(1450)
        for args in ((1450, "P", 1500), (947, "X", 1500), (1194, "M", 65536)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.camera.meter(*args)


if __name__ == "__main__":
    unittest.main()
