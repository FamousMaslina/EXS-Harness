"""Revised B7 preview and native dialog events with supplied RAM and clock."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class PreviewMenuTests(unittest.TestCase):
    def setUp(self):
        from c2re.c720_b7 import Bench
        self.bench = Bench()

    def test_preview_layouts(self):
        # test_remote.py uses a synthetic 640-column source. Vary both axes
        # independently so a wrong row stride also changes the expected image.
        for selector, rows in ((0x401, 420), (0x402, 504)):
            with self.subTest(selector=hex(selector), rows=rows):
                image = bytes((x * 17 + y * 37) & 255 for y in range(rows) for x in range(640))
                expected = bytes((image[640 * y + x] >> 6) * 85
                                 for y in range(0, rows, rows // 84) for x in range(0, 640, 5))
                result = self.bench.preview(selector, rows, image)
                self.assertEqual(len(result["pixels"]), 10752)
                self.assertEqual(result["pixels"], expected)
                self.assertEqual(result["tick"], 100000)
                self.assertEqual(result["sequence"], 1)

    def test_unsupported_selector(self):
        result = self.bench.preview(0xC05, 420, bytes([255]) * (640 * 420))
        self.assertIsNone(result["pixels"])
        self.assertEqual((result["sequence"], result["tick"]), (0, 0))

    def test_native_right_and_back(self):
        # remote.h maps Back to OK on tabs, Left inside a list.
        for row, op, event in (
            (0, 20, 0x02000004), (3, 20, 0x02000004), (4, 20, 0x02000007),
            (32, 20, 0x02000007), (56, 20, 0x02000007), (0, 18, 0x02000008),
            (4, 18, 0x02000008), (12, 18, 0x02000008), (14, 18, 0x02000008),
            (30, 14, 0x02000005), (46, 15, 0x02000006),
        ):
            with self.subTest(row=row, op=op):
                self.assertEqual(self.bench.menu(row, op), event)

    def test_guards(self):
        # Revised B7 test_menu_guards.py excludes Card, Setup and untracked dialogs.
        for row in (2, 3, 7, 9, 10, 45):
            with self.subTest(row=row):
                self.assertEqual(self.bench.menu(row, 18), 0)
        for row in (15, 29, 57, 79):
            with self.subTest(row=row):
                self.assertEqual(self.bench.menu(row, 20), 0)
        self.assertEqual(self.bench.menu(32, 15, table=0x408451FC), 0)
        self.assertEqual(self.bench.menu(32, 15, expected_dial=6), 0)


if __name__ == "__main__":
    unittest.main()
