"""Opt-in Full C-720UZ focus requests and synthetic crop descriptors.

The five operations per zoom and the wait fault come from c720uz-mf/results.json.
These 46 synthetic references have no optical meaning.
"""
import os
from pathlib import Path
import sys
import unittest


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
FULL = HERE.parents[1] if HERE.parent.name == "checks" else ROOT / "exsharness-full"
sys.path.insert(0, str(FULL))
REFERENCES = tuple(168 + 3 * i for i in range(46))


class FocusTests(unittest.TestCase):
    def test_request_matrix(self):
        from c2re.c720_focus import Focus
        focus = Focus(REFERENCES)
        for zoom, ref in enumerate(REFERENCES, 1):
            for opcode, delta in ((6, -1), (6, 0), (6, 1), (7, -1), (7, 1)):
                with self.subTest(zoom=zoom, opcode=opcode, delta=delta):
                    if opcode == 6:
                        result = focus.move(zoom, opcode, ref + delta)
                    else:
                        result = focus.move(zoom, opcode, 1, direction=int(delta > 0))
                    self.assertEqual((result["zoom"], result["opcode"]), (zoom, opcode))
                    self.assertEqual((result["delta"], result["reported_delta"]), (delta, delta))
                    drives = [[1], [4, int(delta > 0), 1], [8]] if delta else []
                    self.assertEqual(result["drive"], drives)
                    self.assertEqual(result["wait_return"], 0 if delta else None)
                    self.assertEqual(result["tracking_refreshes"], int(bool(delta)))
                    self.assertFalse(result.get("physical_movement"))

    def test_wait_failure_can_still_update_the_position(self):
        from c2re.c720_focus import Focus
        result = Focus(REFERENCES).move(1, 7, 1, direction=1, failed_wait=True)
        self.assertEqual(result["drive"], [[1], [4, 1, 1], [8]])
        self.assertEqual(result["wait_return"], -1)
        self.assertEqual(result["reported_delta"], 1)
        self.assertEqual(result["tracking_refreshes"], 1)
        self.assertIs(result["completion_confirmed"], False)
        self.assertFalse(result.get("physical_movement"))

    def test_signed_counts_across_zero(self):
        from c2re.c720_focus import Focus
        focus = Focus((-2, *REFERENCES[1:-1], 3))
        for zoom, target, delta, direction in ((1, 3, 5, 1), (46, -2, -5, 0)):
            with self.subTest(zoom=zoom):
                result = focus.move(zoom, 6, target)
                self.assertEqual(result["reported_delta"], delta)
                self.assertEqual(result["drive"], [[1], [4, direction, 5], [8]])

    def test_reject_invalid_reference_tables_and_requests(self):
        from c2re.c720_focus import Focus
        for table in (REFERENCES[:-1], (*REFERENCES, 0),
                      (-32769, *REFERENCES[1:]), (*REFERENCES[:-1], 32768)):
            with self.subTest(length=len(table), first=table[0], last=table[-1]), self.assertRaises(ValueError):
                Focus(table)
        focus = Focus(REFERENCES)
        for args in ((0, 6, 1), (47, 7, 1), (1, 5, 1), (1, 6, -32769),
                     (46, 6, 32768), (1, 7, 1, 2), (1, 7, -1, 0), (1, 7, 32767, 1)):
            with self.subTest(request=args), self.assertRaises(ValueError):
                focus.move(*args)

    def test_preview_windows_leave_zoom_setting_untouched(self):
        from c2re.c720_focus import preview
        # Width, height, x, y from the original c720uz-mf/assist.json descriptors.
        for ratio, window in ((100, [339, 254, 4, 2]), (150, [225, 172, 62, 45]),
                              (200, [172, 130, 88, 66]), (300, [118, 90, 115, 86]),
                              (100, [339, 254, 4, 2])):
            with self.subTest(ratio=ratio):
                value = preview(ratio)
                self.assertEqual(list(value["window"]), window)
                self.assertEqual(list(value["output"]), [630, 420])
                self.assertEqual(value["tag_8372"], 100)
        for ratio in (0, 99, 125, 301):
            with self.subTest(ratio=ratio), self.assertRaises(ValueError):
                preview(ratio)


if __name__ == "__main__":
    unittest.main()
