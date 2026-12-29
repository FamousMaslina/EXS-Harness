"""B3 half-press ink and guarded TFT writes. Interruption is a host callback."""
from hashlib import sha256
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
SIZE = 33600
START = 140 * 160 + 24
# Columns from Core's make_font.py, checked against c720uz-v21-b3/b3.json.
FONT = {
    " ": (0,) * 5, "A": (126, 17, 17, 17, 126), "F": (127, 9, 9, 9, 1),
    "+": (8, 8, 62, 8, 8), "-": (8,) * 5, "R": (127, 9, 25, 41, 70),
    "M": (127, 2, 12, 2, 127),
}
INKS = (bytes(168),) + tuple(
    bytes(102 if col & (1 << y) else 17 for y in range(7) for char in text for col in (*FONT[char], 0))
    for text in (" AF ", "AF+ ", "AF-R", " MF ")
)


def frame(activity):
    buf = bytearray(SIZE)
    for y in range(7):
        pos = START + 160 * y
        buf[pos:pos + 24] = INKS[activity][24 * y:24 * (y + 1)]
    return buf


class LabelTests(unittest.TestCase):
    def test_reference_ink(self):
        self.assertEqual(tuple(sha256(ink).hexdigest() for ink in INKS[1:]), (
            "5c9c2d4824154357f74777402ee487fe45171cc98af4113147b1d515cab3a7ed",
            "eb200a8d55f502b367f87645f48c7437dfa73ac5e950926819759ebc70aa695d",
            "c930d9c7d9ce3b14933e5c1e9a795752fd583a05509f025d7af606d57654a5ce",
            "ece873a4f34c0cb547d55a9bf5e35bd12bc53647e6b2d039579b3eab30e66838",
        ))

    def test_submitted_plane_only_and_adjacent_badge(self):
        from c2re.c720_label import Label
        label = Label(INKS)
        expected = [frame(0), frame(0)]
        for n in (0, 1):
            for y in range(132, 150):
                start = y * 160 + 52
                expected[n][start:start + 56] = bytes([133 + n]) * 56
            label.planes[n][:] = expected[n]
        for activity in (1, 2, 3, 4, 0):
            for n in (1, 0):
                with self.subTest(activity=activity, plane=n):
                    label.submit(0x501 + n, activity, mode=5 if activity == 4 else 3)
                    for y in range(7):
                        pos = START + 160 * y
                        expected[n][pos:pos + 24] = frame(activity)[pos:pos + 24]
                    self.assertEqual(label.planes, expected)
                    self.assertEqual(label.badge[n], activity)

    def test_warning_already_present_or_replacing_part_of_owned_word(self):
        from c2re.c720_label import Label
        label = Label(INKS)
        for previous in (0, 1):
            plane = label.planes[1]
            label.submit(0x502, previous)
            # Even a byte identical to the new ink must block an unowned word.
            plane[START + 1] = 0x11 if not previous else 0x77
            expected = frame(0)
            expected[START + 1] = plane[START + 1]
            label.submit(0x502, 2)
            self.assertEqual(plane, expected)
            self.assertEqual(label.badge, [0, 0])
            plane[START + 1] = 0
            label.submit(0x502, 1)
            self.assertEqual(plane, frame(1))

    def test_warning_between_read_and_store_skips_entire_word_then_withdraws(self):
        from c2re.c720_label import Label
        for n, index in ((0, 0), (1, 17), (0, 41)):
            with self.subTest(plane=n, index=index):
                label = Label(INKS)
                pos = START + 160 * (index // 6) + 4 * (index % 6)

                def warn(plane, word):
                    if word == index:
                        self.assertIs(plane, label.planes[n])
                        plane[pos + 2] = 0x77

                label.submit(0x501 + n, 3, interrupt=warn)
                expected = frame(3)
                expected[pos:pos + 4] = bytes((0, 0, 0x77, 0))
                self.assertEqual(label.planes[n], expected)
                self.assertEqual(label.badge[n], 3)
                label.submit(0x501 + n, 3)
                warning = frame(0)
                warning[pos + 2] = 0x77
                self.assertEqual(label.planes[n], warning)
                self.assertEqual(label.planes[1 - n], frame(0))
                self.assertEqual(label.badge, [0, 0])

    def test_visibility_modes_and_focus_paint_interrupt(self):
        from c2re.c720_label import Label
        label = Label(INKS)
        for activity, options in ((4, {}), (1, {"mode": 5}), (1, {"painting": True}),
                                  (1, {"enabled": False})):
            with self.subTest(activity=activity, options=options):
                label.submit(0x501, 2)
                label.submit(0x401, 0)
                self.assertEqual(label.planes[0], frame(2))
                label.submit(0x501, activity, **options)
                self.assertEqual(label.planes[0], frame(0))
                self.assertEqual(label.badge, [0, 0])

    def test_malformed_bitmap_set(self):
        from c2re.c720_label import Label
        for bad in (INKS[:-1], (*INKS[:4], bytes(167)), (INKS[1], *INKS[1:])):
            with self.assertRaises(ValueError):
                Label(bad)


if __name__ == "__main__":
    unittest.main()
