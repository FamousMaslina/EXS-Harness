"""Nikon application update fragments. Command addresses do not imply sector sizes."""
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] if HERE.parent.name == "checks"
                       else HERE.parents[2] / "exsharness-full"))
from c2re.nikon_update import Commands, inspect_update


# Independently hashed linked code in the original headerless .bin extracts,
# ranges [0x3b4d4,0x3bc68) and [0x40c6c,0x41404) from fw_coolpix4500-2500_c2.md.
PROFILES = {
    "e2500": (1634164, 0x0439F800, 0x794, 0x0439FE54, 0x1FF800, 0x1A0000,
              "64f5a1484ef00729a3a7411c85d923941b1008e0127b3ccb85a49feb8cdd40c8"),
    "e4500": (1946740, 0x043F7800, 0x798, 0x043F7E58, 0x1FC000, 0x1F8000,
              "3277e267c4aaf5c35a622bd410ae8dc904fac046022af8df5a62048bbca331cd"),
}


def expected_erase(region):
    # E2500 0x3b784..0x3b8ac calls 0x3b590 per selector. Its low branch
    # at 0x3b5fc emits 0x50. E4500 0x40d78..0x40f24 has just one prefix.
    if region == "e2500":
        selectors = list(range(0x10000, 0x1A0000, 0x10000))
        prefix = [[0xFAAAA, 0xAA], [0xF5554, 0x55], [0xFAAAA, 0x80],
                  [0xFAAAA, 0xAA], [0xF5554, 0x55]]
        return selectors, [pair for address in selectors for pair in prefix + [[address, 0x50]]]
    selectors = list(range(0x10000, 0x200000, 0x10000))
    prefix = [[0x4AAAA, 0xAA], [0x45554, 0x55], [0x4AAAA, 0x80],
              [0x4AAAA, 0xAA], [0x45554, 0x55]]
    return selectors, prefix + [[address, 0x30] for address in selectors]


class NikonUpdate(unittest.TestCase):
    def test_worker_and_halfword_limit(self):
        for region, (stock, dest, size, worker, marker, upper, digest) in PROFILES.items():
            limit = upper - 0x10000
            selectors, commands = expected_erase(region)
            for length in (None, 1, 3, limit - 1, limit, limit + 1, 0x200000):
                with self.subTest(region=region, length=length):
                    result = inspect_update(region) if length is None else inspect_update(region, length)
                    self.assertEqual(result["region"], region)
                    self.assertEqual((result["relocated"], result["size"], result["worker"],
                                      result["sha256"]), (dest, size, worker, digest))
                    # The workers add one then shift right at 0x3bb74 and 0x41310.
                    n = stock if length is None else length
                    self.assertEqual(result["upper"], upper)
                    self.assertEqual(result["halfwords"], (n + 1) // 2)
                    self.assertIs(result["fits"], n <= limit)
                    # Erase occurs before the bound comparison. Marker arguments
                    # describe a separate fragment, even for an oversized length.
                    self.assertEqual(result["erase_selectors"], selectors)
                    self.assertEqual(result["commands"], commands)
                    self.assertEqual((result["marker"], result["marker_value"]), (marker, 0xAAAA))
                    self.assertIs(result["marker_isolated"], True)
                    self.assertIs(result["physical"], False)
                    self.assertIs(result["flash_programmed"], False)
                    self.assertIs(result["geometry_verified"], False)
                    self.assertGreater(result["workarounds"]["SPARC late execution hook"], 0)

    def test_sink_refuses_status_reads_and_malformed_commands(self):
        recorder = Commands()
        with self.assertRaisesRegex(RuntimeError, "flash read"):
            recorder.read(None, 0x10000, 2, None)
        for address, width in ((0x10001, 2), (0x10000, 1), (0x10000, 4)):
            with self.assertRaises(RuntimeError):
                recorder.write(None, address, width, 0x50, None)
        self.assertEqual(recorder.rows, [])

    def test_invalid_length(self):
        for region in PROFILES:
            for length in (0, -1, 0x200001, True, 2.0):
                with self.subTest(region=region, length=length), self.assertRaises(ValueError):
                    inspect_update(region, length)

    def test_wrong_profile(self):
        for region in ("global", "japan", "c720uz", "f810", "custom", "e9999"):
            with self.subTest(region=region), self.assertRaises(ValueError):
                inspect_update(region)


if __name__ == "__main__":
    unittest.main()
