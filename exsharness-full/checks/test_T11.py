"""Revised B7 pc_turn and AF guard checks with supplied events and replies."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

DISPLAY = (0x04000020, 0x03000105, 0x04000060)
IDLE = 0x03000109
DOWN, RELEASE = 0x02000101, 0x02010100
LOCK, WEAK = (0x300, 0x03000003), (0x202, 0x02020003)


class RemoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from c2re.c720_b7 import Bench
        cls.bench = Bench()

    def check_turn(self, first, second, event, pending=True, reason=0, **kwargs):
        # pc_turn precedes dispatch, so IDLE leaves the request pending.
        result = self.bench.turn(first, second, **kwargs)
        self.assertEqual(result["event"], event)
        self.assertIs(result["pending"], pending)
        self.assertEqual(result["reason"], reason)
        self.assertIs(result["after_drain"], event == IDLE)

    def test_both_rings_wrap_and_eight_event_limit(self):
        # B7 remote.h and test_busy_queue.py start each ring at slot 15.
        self.check_turn((), (), IDLE)
        eight = (DISPLAY * 3)[:8]
        self.check_turn(eight, eight, IDLE)
        for first, second in ((DISPLAY * 3, ()), ((), DISPLAY * 3)):
            self.check_turn(first, second, 0)

    def test_local_and_unknown_events_and_unrelated_wait_take_priority(self):
        for event in (0x02000006, 0x02020400, 0x04000040, 0x0300010A):
            mixed = (DISPLAY[0], event, DISPLAY[1])
            with self.subTest(event=hex(event)):
                self.check_turn(mixed, DISPLAY, 0)
                self.check_turn(DISPLAY, mixed, 0)
        self.check_turn(DISPLAY, (), 0, caller=0x4004BFAF)

    def test_expiry_at_three_million_ticks_across_wrap(self):
        for queued in (0, 0xFFFF0000):
            with self.subTest(queued=queued):
                last = (queued + 2_999_999) & 0xFFFFFFFF
                self.check_turn(DISPLAY, (), IDLE, now=last, queued=queued)
                self.check_turn((), DISPLAY, 0, False, 2, now=last + 1, queued=queued)

    def check_focus(self, pair, expected, status=0, **kwargs):
        result = self.bench.focus(status, *pair, **kwargs)
        self.assertEqual((result["event"], result["focus"], result["stage"]), expected)

    def test_af_readiness_and_low_contrast(self):
        # af-outcomes.json distinguishes weak, cancelled and failed wait
        # despite identical result/worker replies in all three cases.
        for pair, focus in ((LOCK, 2), (WEAK, 3)):
            with self.subTest(pair=pair):
                self.check_focus(pair, (0, focus, 1), ready=6)
                self.check_focus(pair, (DOWN, focus, 3))
                self.check_focus(pair, (RELEASE, focus, 7), cancel=True)
                self.check_focus(pair, (RELEASE, focus, 8), fault=True)

    def test_af_status_and_worker_mismatch(self):
        # B7 af.h records failed status/result/worker in bits 0/1/2.
        self.check_focus(LOCK, (RELEASE, 9, 8), status=1)
        self.check_focus((WEAK[0], LOCK[1]), (RELEASE, 10, 8))
        self.check_focus((LOCK[0], WEAK[1]), (RELEASE, 12, 8))
        self.check_focus(WEAK, (RELEASE, 15, 8), status=1)


if __name__ == "__main__":
    unittest.main()
