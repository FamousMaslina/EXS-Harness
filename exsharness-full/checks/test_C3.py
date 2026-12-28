"""Opt-in C-2 synthetic CIS transfer and saved-row checks."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.firmware import load_firmware


class CISTests(unittest.TestCase):
    def test_reader(self):
        from c2re.c2_cis import check

        single = [[292, 0, 528]]
        split = [[292, 0, 256], [292, 512, 8], [292, 256, 256], [292, 520, 8]]
        for region in ('global', 'japan'):
            fw = load_firmware(region)
            for geometry, request, transfers in [(1, 292, single), (2, 146, split)]:
                for slot, valid in [(0, True), (1, True), (None, True), (0, False)]:
                    expected = dict(geometry=geometry, marker_half=slot, prefix=valid,
                                    validation=0 if valid else 1, saved_le='2401' if valid else 'eeee',
                                    transfers=transfers * (2 if valid else 1))
                    if valid:
                        expected.update(request=request, parsed='' if slot is None else 'SDK')
                    for observe in (True, False):
                        with self.subTest(region=region, geometry=geometry, slot=slot,
                                          prefix=valid, observe=observe):
                            self.assertEqual(check(fw, geometry, slot, valid, observe), expected)
            self.assertEqual(load_firmware(region), fw)

    def test_unsupported(self):
        from c2re.c2_cis import check

        fw = load_firmware('global')
        for geometry, slot in [(0, 0), (3, 0), (1, -1), (2, 2)]:
            with self.subTest(geometry=geometry, slot=slot), self.assertRaises(ValueError):
                check(fw, geometry, slot)


if __name__ == '__main__':
    unittest.main()
