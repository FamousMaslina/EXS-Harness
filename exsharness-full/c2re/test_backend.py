"""Regression tests for the execution paths used around backend defects."""
from pathlib import Path
import json
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.f810 import RETURN, execute
from c2re.test_f810 import BASE, program
from c2re.probes import BASE as ENTRY, END, machine
from c2re.sparc import ExecutionError, NativeBlocks
from unicorn import sparc_const as sparc


def check_preflight(case, code, defect, unsafe):
    child = subprocess.run([sys.executable, "-B", "-c", code],
                           cwd=Path(__file__).resolve().parents[1], timeout=10,
                           capture_output=True, text=True)
    if unsafe:
        case.assertNotEqual(child.returncode, 0)
        case.assertRegex(child.stderr, rf"RuntimeError: .*{defect}.*\n?$")
    else:
        case.assertEqual(child.returncode, 0, child.stderr)
        case.assertEqual(child.stdout + child.stderr, "")


class DelayedStore(unittest.TestCase):
    def test_preflight_hook_modes(self):
        from unicorn import UC_HOOK_MEM_READ as read, UC_HOOK_MEM_WRITE as write
        modes = [(False, 0, False), (False, read, False), (False, write, True),
                 (False, read | write, True), (True, 0, True)]
        for virtual, hooks, unsafe in modes:
            with self.subTest(virtual=virtual, hooks=hooks):
                check_preflight(self, "from c2re.f810 import guard_delay_store\n"
                                f"guard_delay_store(virtual={virtual}, write_hook={bool(hooks & write)})",
                                "MIPS delay-slot store", unsafe)

    def test_workaround_report(self):
        for slot in (0, 0xac821000):
            with self.subTest(slot=slot):
                image = program(0x3c048001, 0x24020000, 0x14440002, slot,
                                0, 0x24420001, 0x03e00008, 0)
                buf = BASE + 4096
                result = execute(image, BASE, ram=[(buf, 4)], data=[(buf, b"\xff"*4)],
                                 reads=[(buf, 4)])
                self.assertEqual(result["readback"], ["00000000" if slot else "ffffffff"])
                self.assertEqual(result["registers"]["v0"], "0x1")
                self.assertEqual(result["recent"].count(hex(BASE + 20)), 1)
                workarounds = json.dumps(result.get("workarounds", []))
                self.assertEqual("MIPS delay-slot store" in workarounds, bool(slot), workarounds)

    def test_taken_and_fallthrough(self):
        image = program(
            0x24020001,  # li v0,1
            0x14a00002,  # bne a1,zero,+2
            0xac860004,  # sw a2,4(a0) in the delay slot
            0x24420010,  # addiu v0,v0,16 on fallthrough
            0x24420001,  # addiu v0,v0,1 at the target
            0x03e00008, 0,
        )
        buf = BASE + 4096
        for taken, value, offsets in [(1, "0x2", [0, 4, 8, 16, 20, 24]),
                                      (0, "0x12", [0, 4, 8, 12, 16, 20, 24])]:
            with self.subTest(taken=taken):
                run = execute(image, BASE, args=[buf, taken, 0x12345678],
                              ram=[(buf, 12)], data=[(buf, b"\xaa"*12)], reads=[(buf, 12)])
                self.assertEqual(run["readback"], ["aaaaaaaa78563412aaaaaaaa"])
                self.assertEqual(run["registers"]["v0"], value)
                self.assertEqual(run["stop"], hex(RETURN))
                self.assertEqual(run["recent"], [hex(BASE + off) for off in offsets])

    def test_virtual_selector_rejects_delay_store(self):
        # The only virtual-TLB path allows NOP delay slots exclusively.
        entry, stop = 0x800002ec, 0x80000504
        image = program(0x8c820000, 0x08000141, 0xafa20000, *([0]*132))
        image.layout = (("selector", entry, entry + len(image.data), 0),)
        with self.assertRaisesRegex(RuntimeError, "Unexpected bootstrap delay slot") as error:
            execute(image, entry, stops=(stop,), args=[0xff124000],
                    io=[("read", 0xff124000, 4, 37)])
        self.assertIn("MIPS delay-slot store", str(error.exception))

    def test_stock_script_record_order(self):
        from c2re.f810 import Image, PACKAGE
        from c2re.f810_board import script
        if not PACKAGE.is_file():
            self.skipTest("Optional F810 package absent")
        parser = script(Image())["parser"]
        count, *records = map(bytes.fromhex, parser["readback"])
        self.assertEqual(int.from_bytes(count, "little"), 4)
        self.assertEqual([int.from_bytes(row[:4], "little") for row in records],
                         [17, 12, 22, 24])
        self.assertEqual(parser["stop"], hex(RETURN))


class StraightLineStop(unittest.TestCase):
    def test_preflight_actual_stop(self):
        # until_pc.py reported the first PC without hooks and the second
        # with a passive hook. Both had the correct v0, yet an incorrect PC.
        stop = 0xffffffff80010008
        for pc in (0xffffffff80010000, 0xffffffff80010004, stop):
            with self.subTest(pc=hex(pc)):
                check_preflight(self, "from c2re.f810 import guard_stop\n"
                                f"guard_stop({stop:#x}, {pc:#x})",
                                "MIPS stale stop PC", pc != stop)

    def test_explicit_hit_with_stale_pc(self):
        import unicorn
        from unicorn import mips_const
        from unittest.mock import patch

        # Keep the real instruction hook and replace only PC readback.
        read = unicorn.Uc.reg_read

        def stale(cpu, register, *args, **kwargs):
            if register == mips_const.UC_MIPS_REG_PC:
                return 0xffffffff80010004
            return read(cpu, register, *args, **kwargs)

        image = program(0x24020004, 0x24420001, 0x24420001)
        with patch.object(unicorn.Uc, "reg_read", stale):
            with self.assertRaisesRegex(RuntimeError, "MIPS stale stop PC"):
                execute(image, BASE, stops=(BASE + 8,))

    def test_return_without_straight_line_event(self):
        run = execute(program(0x03e00008, 0), BASE)
        self.assertEqual(run["stop"], hex(RETURN))
        self.assertNotIn("MIPS stale stop PC", json.dumps(run.get("workarounds", [])))

    def test_before_third_instruction(self):
        import unicorn
        from unicorn import mips_const
        from unittest.mock import patch

        # Sample the actual CPU before execute() builds its stop report.
        pcs = []
        start = unicorn.Uc.emu_start

        def observe(cpu, *args, **kwargs):
            result = start(cpu, *args, **kwargs)
            pcs.append(cpu.reg_read(mips_const.UC_MIPS_REG_PC))
            return result

        image = program(0x24020004, 0x24420001, 0x24420001)
        with patch.object(unicorn.Uc, "emu_start", observe):
            run = execute(image, BASE, stops=(BASE + 8,))
        self.assertEqual(pcs, [0xffffffff80010008])
        self.assertEqual(run["stop"], "0x80010008")
        self.assertEqual(run["registers"]["v0"], "0x5")
        self.assertEqual(run["recent"], ["0x80010000", "0x80010004"])
        self.assertEqual(run["instructions"], 2)
        self.assertIn("MIPS stale stop PC", json.dumps(run.get("workarounds", [])))

    def test_store_at_stop_is_suppressed(self):
        # li v0,4 / addiu v0,v0,1 / sw v0,0(a0) / addiu v0,v0,1
        image = program(0x24020004, 0x24420001, 0xac820000, 0x24420001)
        buf = BASE + 4096
        for offset, word in [(8, "aaaaaaaa"), (12, "05000000")]:
            with self.subTest(offset=offset):
                run = execute(image, BASE, args=[buf], stops=(BASE + offset,),
                              ram=[(buf, 4)], data=[(buf, b"\xaa"*4)], reads=[(buf, 4)])
                self.assertEqual(run["stop"], hex(BASE + offset))
                self.assertEqual(run["readback"], [word])
                self.assertEqual(run["registers"]["v0"], "0x5")


class GlobalReturn(unittest.TestCase):
    def test_sparse_page_preflight(self):
        # Little-endian jr ra / nop protects a narrow hook at the return PC.
        bounded = "0800e00300000000"
        for prefix, sparse, unsafe in [("", True, True), (bounded, True, False),
                                       ("0800e00301004224", True, True),
                                       ("000000000800e003", True, True),
                                       ("", False, False)]:
            with self.subTest(prefix=prefix, sparse=sparse):
                check_preflight(self, "from c2re.f810 import guard_return\n"
                                f"page = bytes.fromhex('{prefix}').ljust(4096, bytes(1))\n"
                                f"guard_return(page, sparse={sparse})",
                                "MIPS sparse return", unsafe)

    def test_interior_stop_without_return_event(self):
        image = program(0x24020004, 0x24420001, 0x24420001)
        run = execute(image, BASE, stops=(BASE + 8,))
        self.assertEqual(run["stop"], hex(BASE + 8))
        self.assertNotIn("MIPS sparse return", json.dumps(run.get("workarounds", [])))

    def test_return_hook_after_frame_restore(self):
        import unicorn
        from unicorn import mips_const as reg
        from unittest.mock import patch

        image = program(
            0x27bdfff0,  # addiu sp,sp,-16
            0xffbf0008,  # sd ra,8(sp)
            0x241f0000,  # li ra,0
            0xdfbf0008,  # ld ra,8(sp)
            0x03e00008,  # jr ra
            0x27bd0010,  # addiu sp,sp,16
        )
        hits = []
        stop = unicorn.Uc.emu_stop

        def observe(cpu):
            hits.append(cpu.reg_read(reg.UC_MIPS_REG_PC))
            return stop(cpu)

        with patch.object(unicorn.Uc, "emu_stop", observe):
            run = execute(image, BASE, stack=0x81effe00)
        self.assertEqual(hits, [0xffffffff81fff000])
        self.assertEqual(run["stop"], "0x81fff000")
        self.assertEqual(run["registers"]["sp"], "0xffffffff81effe00")
        self.assertEqual(run["registers"]["ra"], "0xffffffff81fff000")
        self.assertEqual(run["recent"], [hex(BASE + off) for off in range(0, 24, 4)])
        self.assertIn("MIPS sparse return", json.dumps(run.get("workarounds", [])))


class NativeStack(unittest.TestCase):
    SP = 0x201f80
    BLOCK = ENTRY + 16
    SAVE, RESTORE = 0x9de3bfa0, 0x81e80000
    RETL, NOP = 0x81c3e008, 0x01000000

    def runner(self, words, block=END + 32):
        cpu = machine(words)
        cpu.reg_write(sparc.UC_SPARC_REG_O7, END - 8)
        runner = NativeBlocks(cpu, [block], END)
        self.addCleanup(runner.close)
        return runner

    def test_depth_seven_preserves_caller(self):
        runner = self.runner([self.SAVE]*7 + [self.RESTORE]*7 + [self.RETL, self.NOP])
        self.assertEqual(runner.run(ENTRY, expected_sp=self.SP), END)
        self.assertEqual(runner.cpu.reg_read(sparc.UC_SPARC_REG_SP), self.SP)

    def test_depth_eight_sentinel(self):
        words = [self.SAVE]*8 + [self.RESTORE]*8 + [self.RETL, self.NOP]
        # A future backend may restore the stack. Compare to an unguarded control.
        control = self.runner(words)
        self.assertEqual(control.run(ENTRY), END)
        actual = control.cpu.reg_read(sparc.UC_SPARC_REG_SP)
        guarded = self.runner(words)
        if actual == self.SP:
            self.assertEqual(guarded.run(ENTRY, expected_sp=self.SP), END)
        else:
            with self.assertRaisesRegex(ExecutionError, "SPARC register-window"):
                guarded.run(ENTRY, expected_sp=self.SP)
            self.assertEqual(guarded.cpu.reg_read(sparc.UC_SPARC_REG_SP), actual)

    def test_wrong_sp_at_declared_block(self):
        # add %sp,-8,%sp / ba BLOCK / nop
        runner = self.runner([0x9c03bff8, 0x10800003, self.NOP, self.NOP, self.NOP], self.BLOCK)
        with self.assertRaisesRegex(ExecutionError, "SPARC register-window"):
            runner.run(ENTRY, expected_sp=self.SP)
        self.assertEqual(runner.hit, self.BLOCK)
        self.assertEqual(runner.cpu.reg_read(sparc.UC_SPARC_REG_SP), self.SP - 8)

    def test_intermediate_frame_default(self):
        # A block entry alone says nothing about ABI depth. A temporary
        # callee SP is legitimate until the caller declares its return frame.
        runner = self.runner([self.SAVE, 0x10800003, self.NOP, self.NOP,
                              self.RESTORE, self.RETL, self.NOP], self.BLOCK)
        self.assertEqual(runner.run(ENTRY), self.BLOCK)
        self.assertEqual(runner.cpu.reg_read(sparc.UC_SPARC_REG_SP), self.SP - 96)

    def test_declared_inner_frame(self):
        runner = self.runner([self.SAVE, 0x10800003, self.NOP, self.NOP, self.NOP], self.BLOCK)
        self.assertEqual(runner.run(ENTRY, expected_sp=self.SP - 96), self.BLOCK)

    def test_return_process_status(self):
        # Probe both native entry points. Never use a caught test assertion
        # or a generic nonzero exit as evidence that the actual guard ran.
        probe = """
import sys
from unicorn import sparc_const as r
from c2re.probes import BASE, END, machine
from c2re.sparc import NativeBlocks, run_native_to_nop
depth = int(sys.argv[1])
cpu = machine([0x9de3bfa0]*depth + [0x81e80000]*depth + [0x81c3e008, 0x01000000])
cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
if sys.argv[2] == "blocks":
    NativeBlocks(cpu, [END + 32], END).run(BASE, expected_sp=0x201f80)
else:
    run_native_to_nop(cpu, BASE, END)
"""
        for mode in ("blocks", "native"):
            for depth in (7, 8):
                with self.subTest(mode=mode, depth=depth):
                    child = subprocess.run(
                        [sys.executable, "-B", "-c", probe, str(depth), mode],
                        cwd=Path(__file__).resolve().parents[1], timeout=10,
                        capture_output=True, text=True)
                    if depth == 7:
                        self.assertEqual(child.returncode, 0, child.stderr)
                        self.assertEqual(child.stdout + child.stderr, "")
                    else:
                        self.assertNotEqual(child.returncode, 0)
                        self.assertRegex(child.stderr, r"ExecutionError: .*SPARC register-window.*\n?$")


class LateHook(unittest.TestCase):
    DEFECT = "SPARC late execution hook"

    def test_insert_and_remove(self):
        from c2re.sparc import run_native_to_nop
        from unicorn import UC_HOOK_BLOCK, UC_HOOK_MEM_READ

        for warm in (False, True):
            with self.subTest(warm=warm):
                cpu = machine([0x81c3e008, 0x90022001])
                cpu.reg_write(sparc.UC_SPARC_REG_O7, END - 8)
                if warm:
                    run_native_to_nop(cpu, ENTRY, END)
                memory = cpu.hook_add(UC_HOOK_MEM_READ, lambda *_: None)
                cpu.hook_del(memory)
                self.assertNotIn(self.DEFECT, cpu.workarounds)
                seen = []
                hook = cpu.hook_add(UC_HOOK_BLOCK, lambda c, a, s, d: seen.append(a),
                                    begin=ENTRY, end=ENTRY)
                self.assertEqual(self.DEFECT in cpu.workarounds, warm)
                run_native_to_nop(cpu, ENTRY, END)
                self.assertEqual(seen, [ENTRY])
                cpu.hook_del(hook)
                self.assertIn(self.DEFECT, cpu.workarounds)
                run_native_to_nop(cpu, ENTRY, END)
                self.assertEqual(seen, [ENTRY])
                self.assertEqual(cpu.reg_read(sparc.UC_SPARC_REG_O0), 2 + warm)

    def test_failed_flush_disallows_reuse(self):
        code = """
import sys
from unittest.mock import patch
from c2re.probes import BASE, END, machine
from c2re.sparc import run_native_to_nop
from unicorn import UC_HOOK_BLOCK, UC_ERR_ARG, UcError, sparc_const as r
cpu = machine([0x81c3e008, 0x90022001])
cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
remove = sys.argv[1] == "remove"
if remove:
    handle = cpu.hook_add(UC_HOOK_BLOCK, lambda *_: None)
run_native_to_nop(cpu, BASE, END)
with patch.object(cpu, "ctl_flush_tb", side_effect=UcError(UC_ERR_ARG)):
    try:
        if remove:
            cpu.hook_del(handle)
        else:
            cpu.hook_add(UC_HOOK_BLOCK, lambda *_: None)
    except RuntimeError as error:
        print(str(error))
    else:
        raise AssertionError("missed flush failure")
run_native_to_nop(cpu, BASE, END)
"""
        for action in ("insert", "remove"):
            with self.subTest(action=action):
                child = subprocess.run([sys.executable, "-B", "-c", code, action],
                                       cwd=Path(__file__).resolve().parents[1], timeout=10,
                                       capture_output=True, text=True)
                self.assertNotEqual(child.returncode, 0)
                self.assertIn(self.DEFECT, child.stdout)
                self.assertIn(self.DEFECT, child.stderr.splitlines()[-1])

    def test_probe_report(self):
        from c2re.probes import run_probes
        report = json.loads(json.dumps(run_probes()))
        self.assertIn(self.DEFECT, report["workarounds"])


class SparcCommand(unittest.TestCase):
    def command(self, words, *, stop=None, command="custom", status=0, arg=5):
        from c2re.firmware import ROOT
        from uuid import uuid4

        home = ROOT / "tmp/re-tools" / ("cpu-test-" + uuid4().hex)
        home.mkdir(parents=True)
        image, out = home / "program.bin", home / "report"
        image.write_bytes(b"".join(word.to_bytes(4, "big") for word in words))
        cli = Path(__file__).resolve().parents[1] / "exs_cli.py"
        args = [sys.executable, "-B", str(cli), "--out", str(out), command]
        if command == "run":
            args.extend(["--camera", "custom"])
        args.extend(["--firmware", str(image), "--format", "raw", "--base", hex(ENTRY),
                     "--entry", hex(ENTRY), "--arg", str(arg)])
        if stop is not None:
            args.extend(["--stop", hex(stop), "--count", "20"])
        child = subprocess.run(args, cwd=ROOT, timeout=25, text=True, capture_output=True)
        report = json.loads((out / "report.json").read_bytes())
        self.assertEqual(child.returncode, status, child.stderr)
        self.assertEqual(report["status"], "failed" if status else "passed")
        if status:
            self.assertNotIn("result", report)
        return report


class InstrumentedJump(SparcCommand):
    DEFECT = "SPARC instrumented JMPL"

    def test_counted_jump_rejected(self):
        # retl / inc %o0 and jmpl %o0,%o7 / inc %o0. The latter has a valid target.
        for cmd, word in (("custom", 0x81c3e008), ("run", 0x9fc20000)):
            with self.subTest(command=cmd):
                report = self.command([word, 0x90022001, 0x01000000], stop=ENTRY + 8,
                                      command=cmd, status=1, arg=ENTRY + 8)
                self.assertIn(self.DEFECT, report["error"])

    def test_stop_before_jump_is_clean(self):
        report = self.command([0x90022001, 0x81c3e008, 0x90022001], stop=ENTRY + 4)
        self.assertEqual(report["result"]["registers"]["o0"], "0x6")
        self.assertNotIn(self.DEFECT, json.dumps(report))

    def test_skipped_jump_is_clean(self):
        # ba +16 / inc %o0 / skipped retl / nop / stop
        words = [0x10800004, 0x90022001, 0x81c3e008, 0x01000000, 0x01000000]
        report = self.command(words, command="run", stop=ENTRY + 16)
        self.assertEqual(report["result"]["registers"]["o0"], "0x6")
        self.assertNotIn(self.DEFECT, json.dumps(report))

    def test_native_return_report(self):
        result = self.command([0x81c3e008, 0x90022001])["result"]
        self.assertEqual(result["registers"]["o0"], "0x6")
        self.assertIn(self.DEFECT, result.get("workarounds", {}))

    def test_split_jump_report(self):
        from c2re.sparc import Boundaries, split_jmpl
        cpu = machine([0x81c3e008, 0x90022001])
        cpu.reg_write(sparc.UC_SPARC_REG_O7, END - 8)
        runner = Boundaries(cpu, [ENTRY])
        self.addCleanup(runner.close)
        self.assertEqual(runner.run(ENTRY), ENTRY)
        self.assertNotIn(self.DEFECT, cpu.workarounds)
        self.assertEqual(split_jmpl(cpu, ENTRY), END)
        self.assertEqual(cpu.reg_read(sparc.UC_SPARC_REG_O0), 1)
        self.assertIn(self.DEFECT, cpu.workarounds)


class Divscc(SparcCommand):
    DEFECT = "SPARClite divscc"
    WORD = 0x94ea000d

    def test_failing_opcode(self):
        for command in ("custom", "run"):
            for stop in (None, ENTRY + 4):
                with self.subTest(command=command, stop=stop):
                    report = self.command([self.WORD, 0x01000000], status=1,
                                          command=command, stop=stop)
                    self.assertIn(self.DEFECT, report["error"])

    def test_stopped_before_opcode(self):
        report = self.command([0x90022001, self.WORD, 0x01000000], stop=ENTRY + 4)
        self.assertEqual(report["result"]["registers"]["o0"], "0x6")
        self.assertNotIn(self.DEFECT, json.dumps(report))

    def test_unrelated_fault(self):
        # The invalid unimp instruction executes before the unreachable divscc.
        report = self.command([0, self.WORD, 0x01000000], status=1)
        self.assertNotIn(self.DEFECT, report["error"])

    def test_substitution_limits(self):
        from c2re.board import C2Board
        from c2re.board_checks import check_logical
        from unittest.mock import patch

        # Replace only the operands at an actual Global division helper stop.
        original = C2Board.run_blocks
        for left, right in [(37, 0), (0x80000000, 1), (37, 0x80000000)]:
            def invalid(board, runner, entry):
                pc = original(board, runner, entry)
                self.assertEqual(pc, 0xdd66c)
                board.cpu.reg_write(sparc.UC_SPARC_REG_O0, left)
                board.cpu.reg_write(sparc.UC_SPARC_REG_O1, right)
                return pc

            with self.subTest(left=left, right=right), patch.object(C2Board, "run_blocks", invalid):
                with self.assertRaisesRegex(RuntimeError, "nonnegative signed-32"):
                    check_logical("global")


if __name__ == "__main__":
    unittest.main()
