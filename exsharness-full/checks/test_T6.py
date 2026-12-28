"""C-720UZ shutter script controls. Ticks represent ordering only.

See c720uz-v11-b2/INTEGRATION.md for the two readiness masks and
c720uz-v21-b2/test_b2.py and af.h for preview handoff and release.
"""
import os
from pathlib import Path
import sys
import unittest


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
FULL = HERE.parents[1] if HERE.parent.name == "checks" else ROOT / "exsharness-full"
sys.path.insert(0, str(FULL))


class ShutterTests(unittest.TestCase):
    def setUp(self):
        from c2re.c720_shutter import replay
        self.run_press = replay

    def test_two_preview_pauses_and_first_lock(self):
        row = self.run_press()
        self.assertEqual(row["tokens"], [0x1202, 0x1201, 0x1301])
        self.assertEqual(row["pauses"], [2, 4])
        self.assertEqual((row["result"], row["readiness"], row["jobs"]), (0x300, 7, 0))
        self.assertIs(row["eligible"], False)
        self.assertEqual(row["seed"], 426)

    def test_matching_telephoto_seed_at_start(self):
        for position in (379, 380, 383, 384, 409, 410, 436, 437, 450, 451):
            with self.subTest(position=position):
                row = self.run_press(previous=position, position=position, tracking=position)
                self.assertIs(row["eligible"], 380 <= position <= 450)
        for change in (dict(zoom=45), dict(zoom=1), dict(previous=425), dict(tracking=425)):
            with self.subTest(change=change):
                row = self.run_press(**{"previous": 426, **change})
                self.assertIs(row["eligible"], False)
                if "previous" not in change:
                    self.assertIsNone(row["seed"])

    def test_half_up_before_readiness_or_resume_discards_seed(self):
        for ready, resume, up, expected in ((7, 2, 8, 426), (2, 7, 8, 426), (5, 5, 5, 426),
                                            (7, 2, 3, None), (2, 7, 3, None), (7, 8, 2, None)):
            with self.subTest(ready=ready, resume=resume, up=up):
                row = self.run_press(previous=426, ready_tick=ready, resume_tick=resume, up_tick=up)
                self.assertEqual(row["seed"], expected)
                self.assertEqual(row["jobs"], 0)
                events = row["events"]
                ticks = [tick for tick, _ in events]
                self.assertEqual(ticks, sorted(ticks))
                self.assertIn((up, "up"), events)
                if expected is not None:
                    self.assertIn((ready, "ready"), events)
                    self.assertIn((resume, "resume"), events)
                    self.assertLess(events.index((ready, "ready")), events.index((up, "up")))
                    self.assertLess(events.index((resume, "resume")), events.index((up, "up")))

    def test_full_before_after_and_at_readiness(self):
        for full in (1, 4, 6):
            for preset, hold, readiness, jobs in ((False, False, 15, 1),
                                                  (True, True, 13, 1), (True, False, 13, 0)):
                with self.subTest(full=full, preset=preset, hold=hold):
                    row = self.run_press(ready_tick=4, full_tick=full, up_tick=8, preset=preset, hold=hold)
                    self.assertEqual((row["readiness"], row["jobs"]), (readiness, jobs))
                    self.assertEqual(row["result"], 0 if preset else 0x300)
                    if preset:
                        self.assertIsNone(row["seed"])
        self.assertEqual(self.run_press(preset=True, hold=True)["readiness"], 5)

    def test_preset_veto_mismatch_and_late_full_do_not_start_jobs(self):
        for overrides in (dict(veto=True), dict(tracking=425), dict(full_tick=6)):
            with self.subTest(change=overrides):
                row = self.run_press(preset=True, hold=True, **{"full_tick": 2, **overrides})
                self.assertEqual(row["jobs"], 0)
                self.assertIsNone(row["seed"])

    def test_worker_nonlocks_never_save_a_previous_position(self):
        for code, result in ((0x2700, 0x202), (0x2701, 0x201), (0x2702, 0x200), (1, 0x200)):
            with self.subTest(code=code):
                row = self.run_press(worker=code, previous=426)
                self.assertEqual(row["result"], result)
                self.assertIsNone(row["seed"])
                self.assertEqual(row["jobs"], 0)

    def test_cancel_before_or_tied_with_ready(self):
        for cancel in (0, 2, 5):
            with self.subTest(cancel=cancel):
                row = self.run_press(ready_tick=5, up_tick=6, full_tick=5, cancel_tick=cancel, previous=426)
                self.assertIn((cancel, "cancel"), row["events"])
                self.assertEqual((row["jobs"], row["result"]), (0, 0))
                self.assertIsNone(row["seed"])

    def test_ticks_must_be_nonnegative_integers(self):
        for name in ("ready_tick", "resume_tick", "up_tick", "full_tick", "cancel_tick"):
            for value in (-1, 2.5):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    self.run_press(**{name: value})


if __name__ == "__main__":
    unittest.main()
