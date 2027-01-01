"""USER 1.030 low-gain commands. These values do not measure sensor response."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class LowGainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from c2re.c720_exposure import Exposure
        cls.camera = Exposure()

    def test_converter_label_and_packed_command(self):
        # B4 INTEGRATION.md and iso.json steps 16/17, B7 EXIF-on retired ID 16.
        for sv, native, display, gain, packed, eligible in (
            (1030, 60, 64, 162, "0010a200259024490200", False),
            (1113, 80, 80, 227, "0010e300259024490200", True),
        ):
            with self.subTest(sv=sv):
                result = self.camera.low_gain(sv)
                self.assertEqual(result["native"], native)
                self.assertEqual(result["display"], display)
                self.assertEqual(result["gain"], gain)
                self.assertEqual(result["packed"], packed)
                self.assertIs(result["b7"], eligible)

    def test_reject_other_sv_and_display_units(self):
        for sv in (64, 80, 947, 1029, 1031, 1112, 1114, 1194, 0x10000 + 1030):
            with self.subTest(sv=sv), self.assertRaises(ValueError):
                self.camera.low_gain(sv)


if __name__ == "__main__":
    unittest.main()
