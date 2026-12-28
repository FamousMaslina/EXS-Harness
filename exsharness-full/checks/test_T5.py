"""C-720UZ USER 1.030 AF worker replies and synthetic metric producer events.

The host recorder in c720uz-v21-af/INTEGRATION.md admits up to 48 rows.
That limit describes the fixture only. Scores are unsigned words, not optics.
"""
import os
from pathlib import Path
import struct
import sys
import unittest


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
FULL = HERE.parents[1] if HERE.parent.name == "checks" else ROOT / "exsharness-full"
sys.path.insert(0, str(FULL))

# Distinct padding at offsets 2 and 12 catches accidental field shifts.
ROW = struct.pack("<hHIIII", -37, 0xCAFE, 0x81234567, 0x44332211, 0xBAD0BAD0, 0xFFFFFFFF)
NEGATIVE = (-37, 0x81234567, 0x44332211, 0xFFFFFFFF)
NEXT = struct.pack("<hHIIII", 372, 0, 4500000, 17, 0, 1100000)
POSITIVE = (372, 4500000, 17, 1100000)


class WorkerResultTests(unittest.TestCase):
    def test_corrected_native_translation(self):
        from c2re.c720_af import translate
        # 0x4006FC04, c720uz-v21-b2/PHYSICAL.md. Earlier notes reversed two outcomes.
        for worker, expected in ((0, 0x300), (0x2700, 0x202), (0x2701, 0x201),
                                 (0x2702, 0x200), (1, 0x200)):
            with self.subTest(worker=worker):
                self.assertEqual(translate(worker), expected)


class MetricTests(unittest.TestCase):
    def setUp(self):
        from c2re.c720_af import MetricTable
        self.table = MetricTable()

    def test_fresh_completion_and_immutable_snapshot(self):
        token = self.table.begin()
        data = bytearray(ROW + NEXT)
        self.table.publish(token, data, 40, 1)
        data[:] = bytes(40)
        self.assertEqual(self.table.read(token), [NEGATIVE, POSITIVE])

    def test_host_limit(self):
        token = self.table.begin()
        self.table.publish(token, (ROW + NEXT) * 24, 960, 1)
        self.assertEqual(self.table.read(token), [NEGATIVE, POSITIVE] * 24)

    def test_missing_bytes_invalid_lengths_and_incomplete_markers(self):
        for raw, length, marker in ((ROW, -20, 1), (ROW, 0, 1), (ROW, 19, 1),
                                    (ROW * 2, 21, 1), (ROW * 49, 980, 1),
                                    (ROW[:-1], 20, 1), (ROW, 40, 1), (ROW, 20, 0), (ROW, 20, 2)):
            with self.subTest(actual=len(raw), length=length, marker=marker):
                token = self.table.begin()
                with self.assertRaises(ValueError):
                    self.table.publish(token, raw, length, marker)
                with self.assertRaises(ValueError):
                    self.table.read(token)

    def test_old_marker_and_delayed_previous_producer_do_not_complete_next_pass(self):
        old = self.table.begin()
        self.table.publish(old, ROW, 20, 1)
        new = self.table.begin()
        self.assertNotEqual(old, new)
        with self.assertRaises(ValueError):
            self.table.read(old)
        with self.assertRaises(ValueError):
            self.table.publish(old, ROW, 20, 1)
        with self.assertRaises(ValueError):
            self.table.read(new)
        self.table.publish(new, NEXT, 20, 1)
        self.assertEqual(self.table.read(new), [POSITIVE])

    def test_one_retry_only_after_completion(self):
        token = self.table.begin()
        with self.assertRaises(ValueError):
            self.table.retry(token)
        self.table.publish(token, ROW, 20, 1)
        second = self.table.retry(token)
        self.assertNotEqual(token, second)
        for t in (token, second):
            with self.assertRaises(ValueError):
                self.table.read(t)
        self.table.publish(second, NEXT, 20, 1)
        self.assertEqual(self.table.read(second), [POSITIVE])
        with self.assertRaises(ValueError):
            self.table.retry(second)

    def test_cancellation_on_either_pass(self):
        for retry in (False, True):
            for completed in (False, True):
                with self.subTest(retry=retry, completed=completed):
                    token = self.table.begin()
                    if retry:
                        self.table.publish(token, ROW, 20, 1)
                        token = self.table.retry(token)
                    if completed:
                        self.table.publish(token, NEXT, 20, 1)
                    self.table.cancel(token)
                    with self.assertRaises(ValueError):
                        self.table.read(token)
                    with self.assertRaises(ValueError):
                        self.table.retry(token)
                    with self.assertRaises(ValueError):
                        self.table.publish(token, NEXT, 20, 1)


if __name__ == "__main__":
    unittest.main()
