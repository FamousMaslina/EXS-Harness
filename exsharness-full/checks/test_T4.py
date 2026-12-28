"""C-720UZ B3 palette, B4 sampling and B5 interrupted display acceptance tests.

The inputs model overlay ownership during selected display events. They do
not measure LCD timing, or distinguish a native repaint of identical ink.
"""
import hashlib
import os
from pathlib import Path
import random
import sys
import unittest


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
FULL = HERE.parents[1] if HERE.parent.name == "checks" else ROOT / "exsharness-full"
sys.path.insert(0, str(FULL))
SIZE = 33600
BLOCKED = {103 * 160 + 79, 104 * 160 + 80, 95 * 160 + 70, 38 * 160 + 47}

# c720uz-v11-b5/density.json counts and bytes. Last field is SHA-256 of
# test_density.py oracle membership, one 0 or 1 per packed byte in display order.
MASKS = (
    ("shape", 0, 20, 36, 65, 124, "a755456f771b1ac35460cfb322b804899bd2262576f07ea2882c19a759c3f5c1"),
    ("shape", 0, 50, 36, 66, 114, "dcb014941132481bac9896bdc206438da79d59de37876cdc233a3ee64944038e"),
    ("shape", 0, 75, 36, 69, 122, "e303a68b84ee1293da867b501036c040ff03559a4169ada648061e564de07fde"),
    ("shape", 0, 100, 36, 72, 120, "426de67030f81153ecdb90e67ab861b47b08022ab01e2a53b250d339be89951b"),
    ("shape", 1, 20, 20, 131, 778, "0d48c4fa33b0b8c4952ac21d0e1c0b571cb37040b9ebc266cfd192ea786594e8"),
    ("shape", 1, 50, 20, 160, 472, "43863869feeebb61629da92315fd6eb0355c13c1a915c224d8b2b80306b8b168"),
    ("shape", 1, 75, 20, 191, 396, "5a9009162c8f5cfe742aecc22a139c4590b96c47f5fcbb1e13af2026a8fa5a2f"),
    ("shape", 1, 100, 20, 218, 346, "0872e9ddc48c2ab9375d3e764c3ee83be272974f893be1e6a4b041e2a8c5b309"),
    ("shape", 2, 20, 36, 246, 1546, "2f02b546ae58d12e16d0516c5d979a02381c798517a2f9720db1f4c255327df7"),
    ("shape", 2, 50, 36, 357, 1071, "25a8132f27d95a9794104d0ee495bf0e86cbb365003ceddf6da2c021ecb8c7a4"),
    ("shape", 2, 75, 36, 457, 946, "f32d94bd172fbed8e00bf06e3fcc1096dea9f60c905236f38e5f5ad792cd45ef"),
    ("shape", 2, 100, 36, 567, 929, "b4879d34bc168690107e6350dee7e6b99e928218bf55166495cda2b56eddd13a"),
    ("stripes", 2, 100, 20, 20417, 32602, "1a407d4872f091ea4f5340a5a578c17bba2c0b4227fe8803a8fc3619ce877c42"),
    ("texture", 2, 100, 20, 10263, 16391, "e7f6e0b706bbea0296715b97bb8f996e97588f668627885fee1e2e82b1496d7c"),
    ("flat", 2, 100, 20, 0, 0, "c84915d58f2cde58af67d9d2d689c93f08b991e0d041e77444a8d5162e2942a5"),
)


def frame(scene, area):
    if scene == "texture":
        rng = random.Random(44)
        return bytes(rng.randrange(40) for _ in range(640 * 420))
    if scene == "flat":
        return bytes(640 * 420)
    if scene == "stripes":
        return (bytes(4) + bytes([200]) * 4) * 80 * 420
    radius_squared = (48, 144, 210)[area] ** 2 * 0.67
    return bytes(
        180 if x < 8 or x >= 628 or (x - 320) ** 2 + (y - 210) ** 2 < radius_squared else 20
        for y in range(420) for x in range(640)
    )


class SamplingTests(unittest.TestCase):
    def test_native_color_words(self):
        from c2re.c720_overlay import palette
        self.assertEqual(palette(76, 84, 255), 0x4C5F)
        self.assertEqual(palette(252, 128, 128), 0xFC88)

    def test_area_and_density_sites(self):
        from c2re.c720_overlay import sites
        for area, expected in enumerate(((768, 808, 864, 912, 960),
                                         (960, 2928, 5880, 8344, 10800),
                                         (1400, 5320, 11200, 16104, 21000))):
            self.assertEqual(tuple(sites(area, pct) for pct in (0, 20, 50, 75, 100)), expected)
        for args in ((-1, 0), (3, 100), (1, 25)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                sites(*args)

    def test_dense_masks(self):
        from c2re.c720_overlay import dense
        for scene, area, pct, threshold, marks, length, digest in MASKS:
            with self.subTest(scene=scene, area=area, pct=pct):
                source = frame(scene, area)
                luma = bytearray(source)
                count, mask = dense(luma, area, pct, threshold, blocked=BLOCKED.copy(), badge=scene == "texture")
                self.assertEqual(luma, source)
                self.assertEqual((count, len(mask)), (marks, length))
                self.assertFalse(mask & BLOCKED)
                self.assertTrue(all(0 <= i < SIZE for i in mask))
                membership = bytes(i in mask for i in range(SIZE))
                self.assertEqual(hashlib.sha256(membership).hexdigest(), digest)


class DisplayTests(unittest.TestCase):
    def setUp(self):
        from c2re.c720_overlay import Overlay
        self.overlay = Overlay()
        self.planes = self.overlay.planes
        self.assertEqual(self.planes, [bytearray(SIZE), bytearray(SIZE)])
        self.assertIsNot(self.planes[0], self.planes[1])

    def test_warnings_block_both_planes_and_keep_ownership(self):
        a, b = self.planes
        a[17], b[18] = 0x22, 0x33
        self.overlay.paint([17, 18, 19, 20], 0x22)
        self.assertEqual(a[17:21], bytes.fromhex("22 00 22 22"))
        self.assertEqual(b[17:21], bytes.fromhex("00 33 22 22"))
        b[19] = 0x11
        self.overlay.retire()
        self.assertEqual(a[17:21], bytes.fromhex("22 00 00 00"))
        self.assertEqual(b[17:21], bytes.fromhex("00 33 11 00"))
        self.assertEqual((a.count(0), b.count(0)), (SIZE - 1, SIZE - 2))

    def test_scan_rebuilds_only_submitted_plane_around_interrupting_warning(self):
        for plane, ink in ((0, 0x22), (1, 0x66)):
            with self.subTest(plane=plane):
                self.overlay.paint([0, 2345, SIZE - 1], ink)
                for buf in self.planes:
                    buf[:] = bytes(SIZE)
                self.planes[plane][2345] = 0x33
                self.overlay.submit(plane, phase="scan")
                expected = bytearray(SIZE)
                expected[0], expected[2345], expected[-1] = ink, 0x33, ink
                self.assertEqual(self.planes[plane], expected)
                self.assertEqual(self.planes[1 - plane], bytes(SIZE))
                self.overlay.retire()
                self.planes[plane][2345] = 0

    def test_exclusive_defers_each_plane_once(self):
        self.overlay.paint([900, 901], 0x66)
        for buf in self.planes:
            buf[:] = bytes(SIZE)
        for n, expected in ((1, 2), (1, 2), (0, 3)):
            self.overlay.submit(n, phase="exclusive")
            self.assertEqual(self.overlay.pending, expected)
            self.assertFalse(any(self.planes[n]))
        self.planes[0][901] = 0x11
        self.overlay.finish()
        self.assertEqual(self.overlay.pending, 0)
        self.assertEqual(self.planes[0][900:902], bytes.fromhex("66 11"))
        self.assertEqual(self.planes[1][900:902], bytes.fromhex("66 66"))

    def test_hidden_and_retired_masks_do_not_reappear(self):
        for hidden in (True, False):
            self.overlay.paint([42], 0x22)
            self.planes[1][42] = 0
            self.overlay.submit(1, phase="exclusive")
            if hidden:
                self.overlay.submit(0, visible=False)
            else:
                self.overlay.retire()
            self.overlay.finish()
            for n in (0, 1):
                self.overlay.submit(n)
                self.assertFalse(any(self.planes[n]))
            self.assertEqual(self.overlay.pending, 0)

    def test_invalid_ink_and_bounds(self):
        for index, ink in ((-1, 0x22), (SIZE, 0x66), (100, 0x33)):
            with self.subTest(index=index, ink=ink), self.assertRaises(ValueError):
                self.overlay.paint([index], ink)
        self.assertFalse(any(self.planes[0]) or any(self.planes[1]))


if __name__ == "__main__":
    unittest.main()
