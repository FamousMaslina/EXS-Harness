"""Opt-in stock SX745 regression for overlapping ARM runs. Each guest is disposable."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest


HERE = Path(__file__).resolve()
EDITIONS = ("exsharness", "exsharness-full")
ROOT = HERE.parents[2]
EDITION = HERE.parents[1].name
if EDITION not in EDITIONS and len(sys.argv) > 1 and sys.argv[1] in EDITIONS:
    EDITION = sys.argv.pop(1)
STOCK = "a9af26e5e70f9c1ccf86136de4423b3d159a8fa609e6e0780c8e69042125c9c2"
AE, SOLVER, CALL, END = 0x1FC07D0, 0x924C8, 0x924EC, 0x924F0
SP, STOP = 0x2003F00, 0x2100000
EXPECTED = [END, SP, 178]


def child(mode):
    sys.path.insert(0, str(ROOT / EDITION))
    import unicorn as uc
    from unicorn import arm_const as arm
    from c2re import z2

    image = z2.read_image()
    assert sha256(image).hexdigest() == STOCK and uc.__version__ == "2.1.4"
    bench = z2.Bench(image)
    cpu = bench.cpu
    # Stock BL 0x9656C. Selector 3 reaches MOV R1,#0xB2 at 0x965A0,
    # then MOV R0,R1 / POP {R8,R9} / BX LR. No Core or media callbacks.
    assert bench.get(CALL) == 0xEB00101E and bench.get(0x965A0) == 0xE3A010B2
    bench.put(AE + 0x23C, 5)
    bench.put(AE + 0x6C, 10000)

    def state():
        return [cpu.reg_read(reg) for reg in
                (arm.UC_ARM_REG_PC, arm.UC_ARM_REG_SP, arm.UC_ARM_REG_R0)]

    def raw(start, end, r0, limit):
        for i in range(13):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, r0 if i == 0 else 0)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.emu_start(start, end, timeout=500000, count=limit)
        assert not cpu.query(uc.UC_QUERY_TIMEOUT)

    def warm():
        if mode == "runner":
            bench.run(SOLVER)
        else:
            raw(SOLVER, STOP, 0, 2000)
        # 0x926F8 stores the selector-5 command. 0x926F0 stores the R0
        # return value of the last BL before the eight-register epilogue.
        assert state() == [STOP, SP, bench.get(AE + 0x70)], state()
        assert bench.get(AE + 0x84) == 670

    if mode != "cold":
        warm()
    if mode == "runner":
        try:
            result = bench.run(CALL, END, r0=3)
            assert state() == EXPECTED and result[0] == 178
            warm()
            result = bench.run(CALL, END, r0=4)
            assert state() == [END, SP, 340] and result[0] == 340
            result = bench.run(CALL, END, r0=3)
            assert result[0] == 178
        except Exception:
            print("runner PC SP R0", list(map(hex, state())), file=sys.stderr)
            raise
    else:
        if mode == "flushed":
            cpu.ctl_flush_tb()
        # BL through BX LR is thirteen instructions on the selector-3 path.
        # Permit one extra instruction so a missed stop runs MOV R1,R0 once,
        # isolating this fault before the surrounding solver can use a bad frame.
        raw(CALL, END, 3, 14)
    print(json.dumps(state()))


def observe(mode):
    if EDITION not in EDITIONS:
        raise ValueError(f"Pass one of {EDITIONS} before unittest arguments")
    command = [sys.executable, "-B", HERE]
    if HERE.parents[1].name not in EDITIONS:
        command.append(EDITION)
    run = subprocess.run([*command, "--guest", mode], cwd=ROOT, timeout=15,
                         capture_output=True, text=True)
    if run.returncode:
        raise RuntimeError(f"{mode} child exit {run.returncode}\n{run.stdout}\n{run.stderr}")
    values = json.loads(run.stdout)
    print(EDITION, mode, "PC SP R0", list(map(hex, values)), flush=True)
    return values


class RawBackend(unittest.TestCase):
    def setUp(self):
        # A crash, timeout, failed warm-up or different signature must stay red.
        if self._testMethodName == "test_unflushed":
            self.values = observe("unflushed")
            self.assertIn(self.values, (EXPECTED, [END + 4, SP, 178]))

    @unittest.expectedFailure
    def test_unflushed(self):
        """Unicorn 2.1.4 can execute the first instruction after the changed stop."""
        self.assertEqual(self.values, EXPECTED)

    def test_cold(self):
        self.assertEqual(observe("cold"), EXPECTED)

    def test_flushed(self):
        self.assertEqual(observe("flushed"), EXPECTED)


class Runner(unittest.TestCase):
    def test_repeated_full_and_interior_stops(self):
        self.assertEqual(observe("runner"), EXPECTED)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--guest"]:
        child(sys.argv[2])
    else:
        unittest.main()
