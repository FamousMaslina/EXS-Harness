"""B3 timing_reset, timing_exchange and timing.py with a synthetic 3 MHz clock."""
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def stamp(ms):
    return (0xFFF00000 + 3000 * ms) & 0xFFFFFFFF


class TimingTests(unittest.TestCase):
    def setUp(self):
        from c2re.c720_timing import Timing, decode
        self.clock = Timing()
        self.decode = decode

    def test_all_pairs_overwrite_ignore_unrelated_stages_and_reset(self):
        t = self.clock
        t.reset(81)
        for stage, start in ((2, 100), (4, 200)):
            for offset, code in enumerate((1, 2, 11, 12, 13, 9)):
                t.exchange(stage, code, 0, start + 2 * offset)
                t.exchange(stage, code, 1, start + 2 * offset + 1)
        expected = [81] + [0] * 7 + list(range(100, 112)) + list(range(200, 212))
        self.assertEqual(list(t.words), expected)
        t.exchange(3, 12, 0, 301)
        t.exchange(2, 12, 0, 302)
        t.exchange(2, 12, 1, 303)
        t.exchange(4, 99, 0, 304)
        t.exchange(4, 99, 1, 305)
        expected[14:16] = [302, 303]
        expected[30:32] = [304, 305]
        self.assertEqual(list(t.words), expected)
        t.stamp(5, 306)
        t.reset(307)
        self.assertEqual(list(t.words), [307] + [0] * 31)

    def test_wrap_and_repeat_worker_return(self):
        t = self.clock
        t.reset(stamp(0))
        for slot, ms in ((1, 100), (2, 620), (3, 660), (4, 900), (4, 1480), (5, 1520), (6, 2020)):
            t.stamp(slot, stamp(ms))
        for stage, code, begin, end in ((2, 2, 150, 320), (4, 13, 1560, 1880)):
            t.exchange(stage, code, 0, stamp(begin))
            t.exchange(stage, code, 1, stamp(end))
        self.assertEqual(self.decode(t.words), dict(
            start_tick=0xFFF00000, approx_ms=2020, prep_to_selector=620,
            first_worker_to_last_return=820, worker_return_to_notify=540,
            preview_stop_offsets=[100, 1520],
            last_exchanges={"prep_2": [150, 320, 170], "post_13": [1560, 1880, 320]},
        ))

    def test_worker_optional_but_incomplete_or_stale_windows_rejected(self):
        row = [10, 0, 3010, 0, 0, 0, 90000010] + [0] * 25
        result = self.decode(row)
        self.assertEqual(result["approx_ms"], 30000)
        self.assertIsNone(result["first_worker_to_last_return"])
        self.assertIsNone(result["worker_return_to_notify"])
        self.assertEqual(result["preview_stop_offsets"], [None, None])
        for changes in ({0: 0}, {2: 0}, {6: 0}, {6: 90000011}, {1: 4010},
                        {3: 5010}, {4: 5010}, {3: 5010, 4: 4010},
                        {8: 8010}, {9: 8010}, {8: 8010, 9: 7010},
                        {6: 9010, 30: 8010, 31: 10010}, {5: -1}, {5: 1 << 32}, {5: 1.5}):
            with self.subTest(changes=changes):
                broken = row.copy()
                for i, value in changes.items():
                    broken[i] = value
                self.assertIsNone(self.decode(broken))
        self.assertIsNone(self.decode(row[:-1]))
        self.assertIsNone(self.decode(row + [0]))

    def test_reject_out_of_bounds_writes(self):
        t = self.clock
        t.reset(1)
        for method, args in ((t.reset, (-1,)), (t.stamp, (7, 100)), (t.stamp, (0, 100)),
                             (t.stamp, (2, 1 << 32)), (t.exchange, (2, 13, 2, 100))):
            with self.subTest(args=args), self.assertRaises(ValueError):
                method(*args)
        self.assertEqual(list(t.words), [1] + [0] * 31)


if __name__ == "__main__":
    unittest.main()
