"""Adversarial checks for false boundary success and explicit SPARC shims."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.firmware import load_firmware, ROOT
sys.path.insert(0, str(ROOT / "scripts"))
from c2re.probes import BASE, END, machine, run_probes
from c2re.sparc import AlignmentError, Boundaries, NativeBlocks, ExecutionError, split_jmpl, step_delay, run_native_to_nop
from unicorn import sparc_const as r


class ContractTests(unittest.TestCase):
    def test_guest_alignment_guard(self):
        for word in (0xD0024000, 0xD0224000, 0xD0124000, 0xD0324000):
            with self.subTest(word=hex(word)):
                cpu = machine([word, 0x01000000])
                cpu.reg_write(r.UC_SPARC_REG_O1, 0x200001)
                with self.assertRaises(AlignmentError):
                    Boundaries(cpu, [BASE + 4]).run(BASE)

    def test_checkpoint_on_split_delay_slot(self):
        cpu = machine([0x81C3E008, 0x90022001])
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        cpu.reg_write(r.UC_SPARC_REG_O0, 5)
        runner = Boundaries(cpu, [BASE, BASE + 4])
        runner.run(BASE)
        self.assertEqual(split_jmpl(cpu, BASE), END)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 6)
        self.assertEqual(runner.run(BASE + 4), BASE + 4)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 6)

    def test_native_block_hook_preserves_indirect_transfers(self):
        for words in ([0x81C3E008, 0x90022001],
                      [0x9DE3BFA0, 0xB0102007, 0x81C7E008, 0x91EE0000],
                      [0x9FC3C000, 0x90102009]):
            cpu = machine(words)
            cpu.reg_write(r.UC_SPARC_REG_O7, END if words[0] == 0x9FC3C000 else END - 8)
            cpu.reg_write(r.UC_SPARC_REG_O0, 5)
            runner = NativeBlocks(cpu, [BASE], END)
            self.assertEqual(runner.run(BASE), BASE)
            runner.close()
            # Keep a block hook installed at another possible entry while the
            # return/call executes natively; no instruction hook/count/shim.
            runner = NativeBlocks(cpu, [END + 0x100], END)
            self.assertEqual(runner.run(BASE), END)
            self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), {0x81C3E008: 6, 0x9DE3BFA0: 7, 0x9FC3C000: 9}[words[0]])

    def test_native_block_external_watchdog_is_explicit(self):
        cpu = machine([0x01000000])
        runner = NativeBlocks(cpu, [BASE], END)
        with self.assertRaises(ValueError):
            runner.run(BASE, timeout_us=0)
        self.assertEqual(runner.run(BASE, timeout_us=0, external_watchdog=True), BASE)

    def test_exact_images_and_conversion(self):
        for region in ("global", "japan"):
            fw = load_firmware(region)
            self.assertEqual(fw.offset(BASE), 0)
            self.assertEqual(fw.offset(BASE, package=True), 0x60)
            self.assertEqual(fw.read(BASE, 4), bytes.fromhex("a1480000"))
            for va, size in ((0, 4), (BASE - 1, 1), (BASE, 0),
                             (BASE + len(fw.payload), 1), (BASE + len(fw.payload) - 1, 2)):
                with self.assertRaises(ValueError):
                    fw.read(va, size)
        with self.assertRaises(ValueError):
            load_firmware("unknown")

    def test_native_basics(self):
        self.assertTrue(run_probes()["contract_passed"])

    def test_native_full_returns_without_instrumentation(self):
        cases = (([0x81C3E008, 0x90022001], 6),
                 ([0x9DE3BFA0, 0xB0102007, 0x81C7E008, 0x91EE0000], 7))
        for words, expected in cases:
            cpu = machine(words)
            cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
            cpu.reg_write(r.UC_SPARC_REG_O0, 5)
            run_native_to_nop(cpu, BASE, END)
            self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), expected)
            self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_SP), 0x201F80)

    def test_genuine_stock_return_without_instrumentation(self):
        for region in ("global", "japan"):
            fw = load_firmware(region)
            for status in (0x00, 0xF0, 0xFF):
                # Only this helper's original bytes; target is a separate NOP.
                cpu = machine([0x01000000])
                cpu.mem_map(0x16000, 0x1000)
                cpu.mem_write(0x16414, fw.read(0x16414, 0x5C))
                cpu.reg_write(r.UC_SPARC_REG_O0, status)
                cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
                run_native_to_nop(cpu, 0x16414, END)
                self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), min(4, (status ^ 255).bit_count()))

    def test_native_mode_guards(self):
        cpu = machine([0x01000000])
        runner = Boundaries(cpu, [BASE])
        with self.assertRaises(ValueError):
            run_native_to_nop(cpu, BASE, END)
        runner.close()
        with self.assertRaises(ValueError):
            run_native_to_nop(cpu, BASE, END, timeout_us=0)
        with self.assertRaises(ValueError):
            run_native_to_nop(cpu, BASE, BASE + 4)

    def test_native_mode_times_out(self):
        cpu = machine([0x10800000, 0x01000000])
        with self.assertRaises(ExecutionError):
            run_native_to_nop(cpu, BASE, END, timeout_us=10_000)

    def test_context_restore_does_not_restore_memory(self):
        cpu = machine([0x01000000])
        initial = cpu.context_save()
        cpu.reg_write(r.UC_SPARC_REG_O0, 7)
        cpu.mem_write(0x200000, b"changed!")
        cpu.context_restore(initial)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 0)
        self.assertEqual(bytes(cpu.mem_read(0x200000, 8)), b"changed!")

    def test_ecc_rejects_short_fixture_and_invalid_slot(self):
        from emulate_c2_smartmedia_ecc import FirmwareEcc
        ecc = FirmwareEcc(load_firmware("global").payload)
        for data, slot in ((b"", 0), (bytes(255), 0), (bytes(257), 0), (bytes(256), -1), (bytes(256), 2)):
            with self.assertRaises(ValueError):
                ecc.calculate(data, slot)
        with self.assertRaises(ValueError):
            ecc.correct(bytes(256), b"\xff\xff")

    def test_boundary_is_before_instruction(self):
        cpu = machine([0x90102001, 0x90102002])
        runner = Boundaries(cpu, [BASE + 4])
        self.assertEqual(runner.run(BASE), BASE + 4)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 1)
        runner.close()

    def test_budget_landing_at_boundary_is_not_success(self):
        cpu = machine([0x01000000] * 4)
        runner = Boundaries(cpu, [BASE + 4])
        with self.assertRaises(ExecutionError):
            runner.run(BASE, count=1)

    def test_loop_exhaustion_and_unmapped_fetch(self):
        cpu = machine([0x10800000, 0x01000000])
        runner = Boundaries(cpu, [END])
        with self.assertRaises(ExecutionError):
            runner.run(BASE, count=20)
        with self.assertRaises(ExecutionError):
            runner.run(0x300000)

    def test_code_write_protection(self):
        cpu = machine([0xD0224000, 0x01000000])  # st %o0,[%o1]
        cpu.reg_write(r.UC_SPARC_REG_O1, BASE)
        with self.assertRaises(ExecutionError):
            Boundaries(cpu, [BASE + 4]).run(BASE)

    def test_invalid_boundary_and_limits(self):
        cpu = machine([0x01000000])
        for addresses in ([], [BASE + 1], [-4]):
            with self.assertRaises(ValueError):
                Boundaries(cpu, addresses)
        runner = Boundaries(cpu, [END])
        for kwargs in ({"count": 0}, {"timeout_us": -1}):
            with self.assertRaises(ValueError):
                runner.run(BASE, **kwargs)

    def test_split_retl_executes_delay(self):
        cpu = machine([0x81C3E008, 0x90022001])
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        cpu.reg_write(r.UC_SPARC_REG_O0, 5)
        Boundaries(cpu, [BASE]).run(BASE)
        self.assertEqual(split_jmpl(cpu, BASE), END)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 6)

    def test_split_window_return_restores_value_and_stack(self):
        cpu = machine([0x9DE3BFA0, 0xB0102007, 0x81C7E008, 0x91EE0000])
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        Boundaries(cpu, [BASE + 8]).run(BASE)
        self.assertEqual(split_jmpl(cpu, BASE + 8), END)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 7)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_SP), 0x201F80)

    def test_jmpl_target_before_overwriting_link(self):
        cpu = machine([0x9FC3C000, 0x90102009])  # jmpl %o7,%o7
        cpu.reg_write(r.UC_SPARC_REG_O7, END)
        Boundaries(cpu, [BASE]).run(BASE)
        self.assertEqual(split_jmpl(cpu, BASE), END)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O7), BASE)
        self.assertEqual(cpu.reg_read(r.UC_SPARC_REG_O0), 9)

    def test_jmpl_register_operand_and_negative_immediate(self):
        for instruction, setup in ((0x81C20009, {r.UC_SPARC_REG_O0: END - 4, r.UC_SPARC_REG_O1: 4}),
                                   (0x81C23FFC, {r.UC_SPARC_REG_O0: END + 4})):
            cpu = machine([instruction, 0x01000000])
            for reg, value in setup.items():
                cpu.reg_write(reg, value)
            Boundaries(cpu, [BASE]).run(BASE)
            self.assertEqual(split_jmpl(cpu, BASE), END)

    def test_reject_wrong_opcode_unaligned_target_and_control_delay(self):
        cpu = machine([0x01000000, 0x01000000])
        Boundaries(cpu, [BASE]).run(BASE)
        with self.assertRaises(ExecutionError):
            split_jmpl(cpu, BASE)
        cpu = machine([0x81C3E008, 0x01000000])
        cpu.reg_write(r.UC_SPARC_REG_O7, 1)
        Boundaries(cpu, [BASE]).run(BASE)
        with self.assertRaises(ExecutionError):
            split_jmpl(cpu, BASE)
        cpu = machine([0x81C3E008, 0x10800000])
        with self.assertRaises(ExecutionError):
            step_delay(cpu, BASE)


if __name__ == "__main__":
    unittest.main()
