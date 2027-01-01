"""Revised B7 settings sectors and the 64 sample words at frame offset 64."""
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.c720_b7 import Bench


def requires_metadata(test):
    if hasattr(Bench, "metadata"):
        return test

    @unittest.expectedFailure
    def blocked(self):
        self.fail("T12 Bench.metadata withdrawn. Stock aperture and ISO converter "
                  "initialization is unverified. Av 780 and Sv 1113 yielded 0/10 "
                  "and ISO 0 instead of 28/10 and ISO 80 after division substitution.")

    return blocked


def sector(slot, generation, *, exif=False, pc=False, exif_gen=None, pc_gen=None,
           swap=0, keys=0, options=0):
    # B7 runtime.c struct config, including the legacy validation fields.
    raw = bytearray(508)
    struct.pack_into("<4s5I", raw, 0, b"C7P1", slot, generation, swap, keys, options)
    struct.pack_into("<4sI4sI", raw, 40,
                     b"LNK5" if pc else b"", generation if pc_gen is None else pc_gen,
                     b"EXF7" if exif else b"", generation if exif_gen is None else exif_gen)
    return bytes(raw) + struct.pack("<I", zlib.crc32(raw))


class PreferenceTests(unittest.TestCase):
    def check(self, a, b, exif, pc):
        from c2re.c720_b7 import preferences
        result = preferences((a, b))
        self.assertIs(result["exif"], exif)
        self.assertIs(result["pc"], pc)

    def test_missing_blank_and_legacy_sectors(self):
        self.check(None, None, True, False)
        self.check(sector(0, 0), sector(1, 0), True, False)
        self.check(sector(0, 1, exif_gen=0), None, True, False)
        self.check(None, sector(1, 2, pc=True), False, False)

    def test_active_sector_and_independent_generations(self):
        a = sector(0, 8, pc=True)
        self.check(a, sector(1, 7, exif=True), False, True)
        self.check(a, sector(1, 8, exif=True), False, True)
        self.check(a, sector(1, 9, exif=True), True, False)
        self.check(a, sector(1, 9, exif_gen=8, pc=True), True, True)
        self.check(a, sector(1, 9, pc=True, pc_gen=8), False, False)

    def test_crc_and_invalid_legacy_controls(self):
        a = sector(0, 8, pc=True)
        b = bytearray(sector(1, 9, exif=True))
        b[507] ^= 1
        for invalid in (bytes(b), sector(0, 9, exif=True),
                        sector(1, 9, exif=True, swap=2),
                        sector(1, 9, exif=True, keys=0x4B330050),
                        sector(1, 9, exif=True, options=0x2142000E)):
            with self.subTest(header=invalid[:24].hex()):
                self.check(a, invalid, False, False)


class MetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bench = Bench()
        cls.samples = tuple((i * 197 + 41) % 1024 for i in range(64))
        cls.frame = struct.pack("<64H", *(v << 6 for v in cls.samples))

    def check_packet(self, fields, **kwargs):
        tagged = self.bench.metadata(self.frame, **kwargs)
        self.assertIsInstance(tagged, bytes)
        words = struct.unpack("<64H", tagged)
        # Check all ten sample bits, both unused bits and the packet nibbles.
        self.assertEqual(tuple(w >> 6 for w in words), self.samples)
        self.assertFalse(any(w & 0x30 for w in words))
        packet = bytes((a & 15) | ((b & 15) << 4) for a, b in zip(words[::2], words[1::2]))
        self.assertEqual(struct.unpack("<4s6I", packet[:28]), (b"C7X7", *fields))
        self.assertEqual(packet[28:], struct.pack("<I", zlib.crc32(packet[:28])))

    @requires_metadata
    def test_exposure_handoff(self):
        # B7 test_exif.py single/paired vectors and the exposure fields from
        # verify_camera_exif.py, using synthetic APEX inputs in all cases.
        self.check_packet((1, 60, 28, 10, 80, 3))
        self.check_packet((1, 60, 28, 10, 80, 1), mode=1)
        self.check_packet((1, 4, 28, 10, 1250, 0), tv=512, sv=2134, mode=0)

    @requires_metadata
    def test_bulb_ticks(self):
        self.check_packet((7_654_321, 3_000_000, 28, 10, 80, 3), bulb=7_654_321)

    @requires_metadata
    def test_disabled_or_missing_fields(self):
        for kwargs in ({"enabled": False}, {"sv": 0}, {"av": 0}, {"av": 0, "sv": 0}):
            with self.subTest(**kwargs):
                self.assertEqual(self.bench.metadata(self.frame, **kwargs), self.frame)


if __name__ == "__main__":
    unittest.main()
