"""Opt-in paired C-2 checks. Synthetic calibration and serial command sink only."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.firmware import load_firmware


SEEDS = [100, 141, 200, 283, 400, 100, 200, 400]


class GainTests(unittest.TestCase):
    def test_selectors_and_limits(self):
        from c2re.c2_gain import selectors, limits

        bounds = [(100, 400), (141, 143), (200, 202), (283, 285),
                  (398, 400), (100, 102), (200, 202), (398, 400)]
        for region in ('global', 'japan'):
            fw = load_firmware(region)
            self.assertEqual(selectors(fw), SEEDS + [100] * 248)
            rows = limits(fw)
            self.assertEqual(len(rows), 8)
            for i, row in enumerate(rows):
                with self.subTest(region=region, selector=i):
                    threshold = [1250, 1250, 625, 1250, 312, 1250, 1250, 1250][i]
                    self.assertEqual((row['selector'], row['seed'], row['limit']),
                                     (i, SEEDS[i], threshold))
                    self.assertEqual(row['threshold_cases'], [
                        [n, 1, 56] if n < threshold else [n, 0, 28]
                        for n in (311, 312, 500, 624, 625, 800, 1249, 1250)])
                    lo, hi = bounds[i]
                    self.assertEqual(row['monitor_bounds'], [lo, hi])
                    self.assertEqual(row['monitor'], [[n, max(lo, min(n, hi))]
                        for n in (50, 100, 200, 400, 800, 1000, 1600)])

    def test_serial_and_reporting(self):
        from c2re.c2_gain import shoot

        # The stock interpolation table gives 49% at index 41 in both regions.
        for region in ('global', 'japan'):
            fw = load_firmware(region)
            for iso, gain in [(100, 240), (141, 298), (200, 360), (283, 418),
                              (400, 480), (500, 512), (1000, 777), (1600, 1023)]:
                with self.subTest(region=region, iso=iso):
                    row = shoot(fw, iso, override=gain if iso > 400 else None)
                    self.assertEqual((row['iso'], row['reported'], row['gain']), (iso, iso, gain))
                    self.assertEqual(row['converter'], 'stock' if iso <= 400 else 'host estimate')
                    self.assertEqual(row['private_word'], f'{(iso // 2) % 256:02x}{gain:06x}')
                    regs = [[2, gain % 64], [3, gain // 64], [7, 9], [8, 7], [9, 5], [10, 3], [6, 10]]
                    self.assertEqual(row['registers'], regs)
                    bus = []
                    for register, value in regs:
                        word = int(f'{value:06b}{register:08b}'[::-1], 2)
                        bus.append(['0xa009a0', word])
                        bus.extend(['0xa009a4', v] for v in (17, 18, 16))
                    self.assertEqual(row['mmio'], bus)
            custom = shoot(fw, 283, anchors=(100, 200, 300), pixels=(2, 4, 6, 8))
            self.assertEqual(custom['registers'][2:6], [[7, 8], [8, 6], [9, 4], [10, 2]])
            self.assertEqual(custom['gain'], 249)

    def test_invalid_inputs(self):
        from c2re.c2_gain import shoot

        fw = load_firmware('global')
        for iso, code in [(99, None), (800, None), (1601, 600), (800, -1), (800, 1024)]:
            with self.subTest(iso=iso, code=code), self.assertRaises(ValueError):
                shoot(fw, iso, override=code)


if __name__ == '__main__':
    unittest.main()
