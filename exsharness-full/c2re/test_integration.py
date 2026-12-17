"""Regression oracles for the EXSpark investigation's false successes."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.integration import TickBudget, WorkObserver, require_completion, neutral_rgb
from c2re.probes import BASE, END, machine
from c2re.sparc import NativeBlocks, run_native_to_nop
from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE, sparc_const as r


class IntegrationTests(unittest.TestCase):
    def test_same_bytes_redraw_is_detected_as_work(self):
        # st %o0,[%o1]; retl; nop. Write zero over an already-zero byte range.
        cpu = machine([0xD0224000, 0x81C3E008, 0x01000000])
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        cpu.reg_write(r.UC_SPARC_REG_O0, 0)
        cpu.reg_write(r.UC_SPARC_REG_O1, 0x200100)
        observer = WorkObserver(cpu, framebuffer=0x200100, budget=TickBudget(stride=4, height=2, max_rows=1))
        run_native_to_nop(cpu, BASE, END)
        self.assertEqual(bytes(cpu.mem_read(0x200100, 8)), bytes(8))
        self.assertEqual(observer.finish()["written_rows"], 1)
        with self.assertRaises(AssertionError):
            observer.finish(settled=True)
        observer.close()

    def test_consumed_ready_packet_requires_completion(self):
        good = [(0x2BFC4, [0x92894567, 2]), (0x2A51C, [1]), (0x2A51C, [0])]
        require_completion(good)
        for bad in ([], good[:1], good[1:], good[::-1], good + good):
            with self.subTest(trace=bad), self.assertRaises(AssertionError):
                require_completion(bad)
        require_completion([], ready=False)
        with self.assertRaises(AssertionError):
            require_completion(good, ready=False)
        require_completion([(0x2A51C, [4])], control=False, modes=(4,))
        require_completion([(0x2A51C, [7])], control=False, modes=(7,))

    def test_whole_frame_idle_and_extra_reads_fail(self):
        budget = TickBudget()
        before = bytes(184 * 240)
        after = bytearray(before)
        for row in range(16):
            after[row * 184] = 1
        budget.check(before, after, reads_before=3, reads_after=4)
        after[16 * 184] = 1
        with self.assertRaises(AssertionError):
            budget.check(before, after, reads_before=3, reads_after=4)
        for settled, reads in ((False, 2), (True, 1)):
            with self.assertRaises(AssertionError):
                budget.check(before, before, reads_before=0, reads_after=reads, settled=settled)
        with self.assertRaises(AssertionError):
            budget.check(before, after, reads_before=0, reads_after=0, settled=True)
        for _ in range(600):
            budget.check(before, before, reads_before=4, reads_after=4, settled=True)

    def test_neutral_palette_rejects_old_dark_white_oracle(self):
        self.assertEqual(neutral_rgb(1), (254, 254, 254))
        self.assertEqual(neutral_rgb(2), (0, 0, 0))
        self.assertEqual(neutral_rgb(6), (128, 128, 128))
        with self.assertRaises(ValueError):
            neutral_rgb(3)

    def test_late_block_observer_sees_cached_code_and_removal(self):
        cpu = machine([0x81C3E008, 0x90022001])
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        cpu.reg_write(r.UC_SPARC_REG_O0, 0)
        run_native_to_nop(cpu, BASE, END)
        seen = []
        hook = cpu.hook_add(UC_HOOK_BLOCK, lambda _c, a, _s, _d: seen.append(a))
        run_native_to_nop(cpu, BASE, END)
        self.assertIn(BASE, seen)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 2)
        cpu.hook_del(hook)
        seen.clear()
        run_native_to_nop(cpu, BASE, END)
        self.assertEqual(seen, [])
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 3)

    def test_late_native_boundary_is_not_lost_in_cache(self):
        cpu = machine([0x81C3E008, 0x90022001])
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        run_native_to_nop(cpu, BASE, END)
        runner = NativeBlocks(cpu, [BASE], END)
        self.assertEqual(runner.run(BASE), BASE)
        with self.assertRaises(ValueError):
            NativeBlocks(cpu, [END + 32], END)
        runner.close()
        runner.close()
        with self.assertRaises(ValueError):
            runner.run(BASE)
        replacement = NativeBlocks(cpu, [END + 32], END)
        self.assertEqual(replacement.run(BASE), END)
        replacement.close()

    def test_external_instruction_hooks_rejected_in_native_modes(self):
        cpu = machine([0x81C3E008, 0x01000000])
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        hook = cpu.hook_add(UC_HOOK_CODE, lambda *_: None)
        with self.assertRaises(ValueError):
            run_native_to_nop(cpu, BASE, END)
        runner = NativeBlocks(cpu, [BASE], END)
        with self.assertRaises(ValueError):
            runner.run(BASE)
        runner.close()
        cpu.hook_del(hook)
        run_native_to_nop(cpu, BASE, END)


if __name__ == "__main__":
    unittest.main()
