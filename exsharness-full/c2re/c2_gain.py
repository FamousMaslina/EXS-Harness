"""C-2 Global/Japan still control fragments with synthetic calibration.

No sensor model. Only the ready bits, bounded positive division and any
explicit high-ISO command are supplied by the host. See FIXTURES.md.
"""

from struct import pack
from unicorn import (
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MEM_WRITE,
    UC_PROT_READ,
    UC_PROT_EXEC,
    UC_PROT_WRITE,
    sparc_const as r,
)
from .firmware import load_firmware
from .sparc import Boundaries, NativeBlocks, new_cpu

if not __debug__:
    raise RuntimeError("Run C-2 fixtures with assertions enabled")

SP, END = 0x201E00, 0x210000
G, ISO = 0x17EF378, 0x17EEA94


class Trial:
    def __init__(self, f, anchors=(240, 360, 480), pixels=(3, 5, 7, 9), override=None):
        if f.region not in ("global", "japan") or f != load_firmware(f.region):
            raise ValueError("Pinned C-2 firmware required")
        self.divisions = []
        agc, pagc = tuple(anchors), tuple(pixels)
        self.divide = 0xDD66C if f.region == "global" else 0xDD534
        self.override = override
        c = self.cpu = new_cpu()
        c.mem_map(f.base, 0xE8000, UC_PROT_READ | UC_PROT_EXEC)
        c.mem_write(f.base, f.payload)
        c.mem_map(END, 4096, UC_PROT_READ | UC_PROT_EXEC)
        c.mem_write(END, b"\x01\x00\x00\x00" * 2)
        for a, b in [
            (0x200000, 8192),
            (0x17DD000, 4096),
            (0x17E2000, 8192),
            (0x17EE000, 0x3000),
            (0xA00000, 8192),
        ]:
            c.mem_map(a, b, UC_PROT_READ | UC_PROT_WRITE)
        c.mem_write(0x17E200C, pack(">3H", *agc))
        c.mem_write(0x17E2060, pack(">4H", *pagc))
        self.put(0xA019B0, 32)
        self.put(0xA009A4, 16)
        self.writes = []

        def bus(cpu, access, addr, size, value, _):
            if size != 4 or addr not in (
                [0xA009A0, 0xA009A4] if access == UC_MEM_WRITE else [0xA009A4, 0xA019B0]
            ):
                raise RuntimeError(f"Unexpected serial access at {addr:#x}/{size}")
            if access == UC_MEM_WRITE:
                self.writes.append([hex(addr), value])

        c.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, bus, begin=0xA00000, end=0xA01FFF)
        self.engine = NativeBlocks(
            c, [self.divide, 0x593E8, 0x54ADC] + ([0x550AC] if override is not None else []), END
        )
        self.run(0x54F04)
        assert tuple(self.get(x) for x in (0x17EF330, 0x17EF380, 0x17EF384)) == agc
        assert tuple(self.get(0x17EF334 + 4 * i) for i in range(4)) == pagc

    def put(self, a, x):
        self.cpu.mem_write(a, x.to_bytes(4, "big"))

    def get(self, a):
        return int.from_bytes(self.cpu.mem_read(a, 4), "big")

    def run(self, pc, stop=END, *args):
        c = self.cpu
        c.reg_write(r.UC_SPARC_REG_SP, SP)
        c.reg_write(r.UC_SPARC_REG_O7, END - 8)
        for i, v in enumerate(args):
            c.reg_write(getattr(r, "UC_SPARC_REG_O" + str(i)), v)
        for _ in range(5):
            hit = self.engine.run(pc, timeout_us=500000)
            a = c.reg_read(r.UC_SPARC_REG_O0)
            if hit == stop:
                self.engine.check_stack(SP)
                return a
            pc = c.reg_read(r.UC_SPARC_REG_O7) + 8
            if hit == self.divide:
                assert c.reg_read(r.UC_SPARC_REG_O1) == 100 and a <= 15200
                v = a // 100
                self.divisions.append([a, 100, v])
            elif hit == 0x550AC:
                assert pc == 0x5931C and a == self.get(ISO) and self.override is not None
                v = self.override
            else:
                raise AssertionError(hex(hit))
            c.reg_write(r.UC_SPARC_REG_O0, v)
        raise AssertionError("resumption limit")

    def stop(self):
        self.engine.close()


def selectors(fw):
    trial = Trial(fw)
    try:
        values = []
        for i in range(256):
            trial.cpu.mem_write(0x17DD8C9, bytes([i]))
            values.append(trial.run(0x49320))
        return values
    finally:
        trial.stop()


def shoot(fw, iso, *, anchors=(240, 360, 480), pixels=(3, 5, 7, 9), override=None):
    """Trace the seven native serial commands and the separate reporting fragment."""
    if type(iso) is not int or not (
        100 <= iso <= 400
        and override is None
        or 500 <= iso <= 1600
        and type(override) is int
        and 0 <= override <= 1023
    ):
        raise ValueError("Use stock ISO 100..400 or ISO 500..1600 with a ten-bit host command")
    if (
        len(anchors) != 3
        or len(pixels) != 4
        or any(type(n) is not int or not 0 <= n < 1024 for n in anchors)
        or any(type(n) is not int or not 0 <= n < 64 for n in pixels)
        or any(not 0 <= b - a <= 152 for a, b in zip(anchors, anchors[1:]))
    ):
        raise ValueError(
            "Three increasing ten-bit anchors (maximum step 152) and four six-bit pixels required"
        )
    t = Trial(fw, anchors, pixels, override)
    try:
        t.put(ISO, iso)
        t.cpu.reg_write(r.UC_SPARC_REG_I0, 1)
        t.run(0x5930C, 0x593E8)
        gain = t.get(G)
        registers = [[2, gain & 63], [3, gain >> 6]]
        registers.extend([i, value] for i, value in enumerate(reversed(pixels), 7))
        registers.append([6, 10])

        # Each serial write must be followed by the complete native strobe.
        def reverse(value, width):
            return sum(((value >> bit) & 1) << (width - 1 - bit) for bit in range(width))

        expected = []
        for addr, value in registers:
            expected.append(["0xa009a0", reverse(addr, 8) << 6 | reverse(value, 6)])
            expected.extend(["0xa009a4", v] for v in (17, 18, 16))
        assert t.writes == expected
        t.put(0x17EF37C, 0)
        t.cpu.mem_write(0x17F07F3, bytes(1))
        t.cpu.reg_write(r.UC_SPARC_REG_L3, 1)
        t.run(0x549A8, 0x54ADC)
        packed = t.get(0x17E30D4)
        reported = int.from_bytes(t.cpu.mem_read(0x17F075C, 2), "big")
        assert t.writes == expected and reported == iso
        assert packed == (((iso // 2) & 255) << 24) | gain
        assert override is None or gain == override
        return dict(
            iso=iso,
            converter="host estimate" if override is not None else "stock",
            gain=gain,
            registers=registers,
            mmio=t.writes,
            private_word=f"{packed:08x}",
            reported=reported,
            calibration="synthetic",
            divisions=t.divisions,
            workarounds={"SPARClite divscc": t.divisions} if t.divisions else {},
        )
    finally:
        t.stop()


SEL = 0x17DD8C9
MON = 0x17EEA90


def limits(f):
    t = Trial(f)
    t.stop()
    c = t.cpu
    m = []
    for sel in range(8):
        c.mem_write(SEL, bytes([sel]))
        threshold = {2: 625, 4: 312}.get(sel, 1250)
        points = []
        checks = Boundaries(c, [0x536AC, 0x4F4A0, 0x4F4BC, 0x4D270])
        try:
            for n in sorted({311, 312, 500, 624, 625, 800, 1249, 1250, threshold - 1, threshold}):
                t.put(0x17EF2E0, n)
                t.put(0x17EEA8C, 0)
                t.put(0x17EEA84, 28)
                assert checks.run(0x535CC, count=128, timeout_us=300000) == 0x536AC
                flag = t.get(0x17EF318)
                assert flag == int(n < threshold)
                t.put(0x17EF318, 0)
                t.put(0x17EF31C, 0)
                t.put(0x17EEA88, n)
                pc = checks.run(0x4F408, count=128, timeout_us=300000)
                assert pc == (0x4F4A0 if flag else 0x4F4BC)
                assert t.get(0x17EF318) == flag
                iris = t.get(0x17EEA84)
                assert iris == (56 if flag else 28)
                points.append([n, flag, iris])
            for mode in [0, 4]:
                for requested in [100, 200, 283, 400, 800, 1000, 1600]:
                    c.reg_write(r.UC_SPARC_REG_I0, mode)
                    t.put(ISO, requested)
                    assert checks.run(0x4D21C, count=50, timeout_us=300000) == 0x4D270
                    assert t.get(ISO) == min(200 if mode == 4 else 400, requested)
        finally:
            checks.close()
        monitor = []
        runner = NativeBlocks(c, [0x494A8], END)
        try:
            seed = [100, 141, 200, 283, 400, 100, 200, 400][sel]
            lo, hi = (100, 400) if sel == 0 else (min(seed, 398), min(seed + 2, 400))
            for n in (50, 100, 200, 400, 800, 1000, 1600):
                t.put(MON, n)
                c.reg_write(r.UC_SPARC_REG_SP, SP)
                assert (
                    runner.run(0x4EAD4, expected_sp=SP) == 0x494A8
                    and c.reg_read(r.UC_SPARC_REG_O7) == 0x4EBA0
                    and c.reg_read(r.UC_SPARC_REG_SP) == SP
                )
                assert t.get(MON) == max(lo, min(hi, n))
                monitor.append([n, t.get(MON)])
        finally:
            runner.close()
        m.append(
            dict(
                selector=sel,
                seed=seed,
                limit=threshold,
                threshold_cases=points,
                monitor_bounds=[lo, hi],
                monitor=monitor,
            )
        )
    assert not t.writes and load_firmware(f.region) == f
    return m
