"""SU-525 paired still-setup fragments. Test-only high register mirror."""

import struct, sys
import unicorn as u
from unicorn import mips_const as r
from .f810 import MEMORY_WIDTHS, guard_delay_store, guard_return, guard_stop, contains
from .f810_extra import thresholds
from .f810_xd import checked_source, U32, sha, physical, signed_va, cpu_value, MASK, STACK, EXIT

EVR = 0x802AF370
UI = 0x80307A7C
MID = 0x802D3024
CMD = 0x802D4488
LOW = 0x802D879C
FRAME = 0x802ACB40
TEMP = 0x81000000
REG = 0xFF102000
# Native high I/O is outside the R4000 direct map. Only these individual
# non-delay lw/sw sites are modeled. No virtual TLB or data hooks.
SITES = {
    0xA1654: 12,
    0xA16DC: 16,
    0xA1704: 20,
    0xA1C50: 56,
    0xA1C7C: 56,
    0xA1F14: 56,
    0xA1F64: 56,
    0xA1D9C: 56,
    0xA1DE0: 56,
    0xA1E14: 60,
    0xA1E38: 64,
    0xA1E6C: 68,
    0xA1EA4: 72,
    0xA1EC8: 76,
    0xA1EFC: 80,
    0xA20E8: 92,
    0xB1B30: 84,
    0xB1B3C: 84,
    0xB1B4C: 84,
    0xB1B60: 88,
    0xB1B70: 84,
    0xB1B8C: 84,
    0x8D774: 0x8000,
    0xA192C: 24,
    0xA1964: 28,
    0xA19A4: 32,
    0xA19DC: 36,
    0xA1A10: 40,
    0xA1A38: 44,
    0xA1A6C: 48,
    0xA1A94: 52,
    0xA1AD4: 24,
    0xA1B14: 28,
    0xA1B44: 32,
    0xA1B84: 36,
    0xA1BC8: 40,
    0xA1BF8: 48,
    0xA1C1C: 52,
}


class Trial:
    def __init__(self, image):
        self.image = image
        cpu = self.cpu = u.Uc(u.UC_ARCH_MIPS, u.UC_MODE_MIPS64 | u.UC_MODE_LITTLE_ENDIAN)
        cpu.ctl_set_cpu_model(r.UC_CPU_MIPS64_R4000)
        self.trace = []
        self.code = []
        self.ram = []
        self.workarounds = {
            "MIPS sparse return": "bounded jr ra / nop and global instruction hook",
            "MIPS stale stop PC": "explicit stop, hit and PC equality",
        }

        self.device = {REG + 56: 0}
        # Native startup (0x8008d010..0x8008d024) clears from 0x802a4d40.
        # The initial portion shares the last application page. Permit data
        # reads from this synthetic cleared span, never stores or execution.
        self.cleared = [(0x2A4D40, 0x2A5000)]
        for name, lo, hi, _ in image.layout:
            if name in ("kernel", "application"):
                self.code.append((physical(lo), physical(hi)))
                cpu.mem_map(physical(lo), (hi - lo + 4095) & ~4095, 5)
                cpu.mem_write(physical(lo), image.read(lo, hi - lo))
        assert self.get(0x802A4D40, 0x2C0) == bytes(0x2C0)
        for base, length in [
            (0x2A5000, 0x1000),
            (0x2AC000, 0x1000),
            (0x2AF000, 0x7000),
            (0x2B9000, 0x1000),
            (0x2C7000, 0x1000),
            (0x2D3000, 0x2000),
            (0x2D7000, 0x3000),
            (0x307000, 0x1000),
            (physical(TEMP), 0x20000),
            (0x1EF0000, 0x10000),
        ]:
            self.ram.append((base, base + length))
            cpu.mem_map(base, length, 3)
        cpu.mem_map(physical(EXIT), 4096, 5)
        self.put(EXIT, U32(0x03E00008) + bytes(4))
        guard_return(self.get(EXIT, 8), sparse=True)
        self.put(EVR, image.read(0x80262830, 0x6800))
        self.put(LOW + 0xF0, U32(TEMP))
        self.put(0x802B9938, U32(0x10000000))
        cpu.hook_add(u.UC_HOOK_CODE, self.observe)

    def put(self, a, b):
        self.cpu.mem_write(physical(a), bytes(b))

    def get(self, a, n):
        return bytes(self.cpu.mem_read(physical(a), n))

    def word(self, a):
        return int.from_bytes(self.get(a, 4), "little")

    def reg(self, n):
        return self.cpu.reg_read(r.UC_MIPS_REG_0 + n) & MASK

    def observe(self, cpu, address, size, user):
        pc = address & MASK
        self.n += 1
        assert self.n < 100000 and address == signed_va(pc) and size == 4
        if pc == self.finish or pc - 0x80000000 in SITES:
            if pc == self.slot:
                raise RuntimeError(
                    "MIPS delay-slot guard: a register stop here can invalidate the transfer"
                )
            self.breakpoint = pc
            cpu.emu_stop()
            return
        if not contains(self.code, physical(pc), 4):
            raise RuntimeError(f"Outside the executable image at {pc:#x}")
        opcode = self.word(pc)
        op = opcode >> 26
        if op in MEMORY_WIDTHS:
            width = MEMORY_WIDTHS[op]
            write = 0x28 <= op <= 0x2E or op >= 0x38
            if write and pc == self.slot:
                guard_delay_store(virtual=False, write_hook=False)
                self.workarounds["MIPS delay-slot store"] = "direct MMU and instruction audit"
            base = cpu.reg_read(r.UC_MIPS_REG_0 + ((opcode >> 21) & 31))
            effective = (base + ((opcode & 65535) ^ 32768) - 32768) & ((1 << 64) - 1)
            va = effective & MASK
            if effective != signed_va(va):
                raise ValueError(f"Noncanonical guest pointer at {pc:#x}")
            start = physical(va) & -width
            if not (
                contains(self.ram, start, width)
                or (not write and contains(self.code, start, width))
                or (not write and contains(self.cleared, start, width))
            ):
                raise ValueError(f"Undeclared capture access at {pc:#x} to {va:#x}/{width}")
        elif op >= 0x20 or op in (0x10, 0x12, 0x13, 0x1C, 0x1D, 0x1E, 0x1F):
            raise ValueError(f"Unqualified instruction at {pc:#x}")
        self.slot = (
            pc + 4
            if (
                op in (1, 2, 3, 4, 5, 6, 7, 20, 21, 22, 23)
                or (op == 0 and opcode & 63 in (8, 9))
                or (op == 17 and opcode >> 21 & 31 == 8)
            )
            else None
        )
        if pc == 0x800AB194:
            self.access.append(self.reg(4))

    def run(self, entry, *args, end=EXIT, saved=None):
        cpu = self.cpu
        self.image.offset(entry, 4)
        if end != EXIT:
            self.image.offset(end, 4)
        old = cpu.context_save()
        self.n = 0
        self.finish = end
        self.access = []
        self.slot = None
        for n, value in {
            29: STACK,
            31: EXIT,
            **{i + 4: v for i, v in enumerate(args)},
            **(saved or {}),
        }.items():
            cpu.reg_write(r.UC_MIPS_REG_0 + n, cpu_value(value))
        pc = entry
        while True:
            self.breakpoint = None
            try:
                cpu.emu_start(signed_va(pc), 0, timeout=5000000)
            except Exception:
                print(
                    "guest PC",
                    hex(cpu.reg_read(r.UC_MIPS_REG_PC) & MASK),
                    self.trace[-3:],
                    file=sys.stderr,
                )
                raise
            pc = self.breakpoint
            if pc is None:
                raise RuntimeError("Missing explicit register stop or timeout")
            guard_stop(signed_va(pc), cpu.reg_read(r.UC_MIPS_REG_PC))
            if pc == end:
                break
            ins = self.word(pc)
            op = ins >> 26
            base = self.reg(ins >> 21 & 31)
            addr = base + struct.unpack("<h", self.get(pc, 2))[0]
            assert (
                addr == REG + SITES[pc - 0x80000000] or (pc == 0x800A1C1C and addr == REG + 44)
            ) and op in (35, 43)
            rt = ins >> 16 & 31
            if op == 35:
                if addr not in self.device:
                    raise ValueError(f"Unseeded register {addr:#x}")
                value = self.device[addr]
                cpu.reg_write(r.UC_MIPS_REG_0 + rt, cpu_value(value))
            else:
                value = self.reg(rt)
                self.device[addr] = value
            self.trace.append([hex(pc), "read" if op == 35 else "write", hex(addr), hex(value)])
            pc += 4
        if end == EXIT:
            assert self.reg(29) == STACK
        result = {
            k: self.reg(n) for k, n in [("result", 2), ("a0", 4), ("a1", 5), ("sp", 29), ("s0", 16)]
        }
        result.update(steps=self.n, evr=[hex(a) for a in self.access])
        cpu.context_restore(old)
        return result


def grant_resource(m, call):
    # Use the stock resource resolver for client 1. Supply group 0, grant slot 1.
    slot = call(0x801562BC, 1)["result"]
    rid = call(0x80156460, 1)["result"]
    assert (slot, rid) == (0x802D477C, 16)
    group = call(0x80142090, 0, rid, slot, end=0x80142148)["s0"]
    assert group == 0x80275CD8
    m.put(STACK + 32, U32(1))
    call(0x80142184, end=0x801421C0, saved={16: group, 17: slot, 18: rid, 20: 0})
    assert m.word(slot + 4) == 0x80275940
    call(0x8015000C, CMD + 0x88, 0)
    desc = struct.unpack("<5I", m.get(CMD + 0x88, 20))
    assert desc == (0xA1CDF400, 0xC08000, 4096, 4096, 3080)
    m.put(STACK + 32, U32(0))
    assert call(0x8016F9BC, 0x80156604, 0, CMD, CMD + 0x88, end=0x8016FA48)["result"] == 0x1F07
    assert call(0x80173EA4, end=0x8017A21C)["result"] == 0x2107
    assert m.get(LOW, 0x88) == m.get(CMD, 0x88)
    assert m.get(0x802D9560, 20) == m.get(CMD + 0x88, 20)
    return desc


def collect(im, iso, size, fixed=False, shift=False):
    m = Trial(im)
    if shift:
        # Positive control in a throwaway RAM mirror, never persisted to the image.
        assert m.get(EVR + 0xF7A, 1) == bytes([49])
        m.put(EVR + 0xF7A, bytes([50]))
    steps = {}

    def call(pc, *args, **kw):
        r = m.run(pc, *args, **kw)
        steps[hex(pc)] = r
        return r

    # Fixed ordinary Program state, normal aspect, JPEG, no burst. Size and ISO
    # are independent starting inputs after the UI's quality reconciliation.
    for off, value in [(0, 6), (0x58, size), (0x60, 1), (0x68, iso)]:
        m.put(UI + off, U32(value))
    call(0x801481DC, MID, UI, 0)
    assert (m.word(MID + 12), m.word(MID + 0x5C), m.word(MID + 0x70)) == (iso, size, 1)
    m.put(0x802D3BB0, m.get(MID, 0x84))
    row = call(0x801166C4)["result"]
    s, q, _, x, y, _ = struct.unpack("<6I", im.read(0x8026F1B0 + 24 * row, 24))
    assert (s, q) == (size, 1) and (x, y) == {1: (2848, 2136), 2: (2048, 1536)}[size]
    call(0x80149FF4, CMD, MID, MID + 0x84, 0)
    assert (m.word(CMD + 20), m.word(CMD + 24)) == (size, iso)
    desc = grant_resource(m, call)
    # The AE task was not executed. Try both a mapped context and identical
    # context across ISO settings. Keep exposure corrections at zero.
    gain = 5 if fixed else call(0x80189D80, iso)["result"]
    m.put(0x802D95B0, U32(gain))
    call(0x8017C96C, end=0x8019FA94)
    call(0x8019FA94, end=0x8008D698)
    dma = call(0x8019F7DC, end=0x800D6B00)
    assert dma["a0"] == 9
    transfer = struct.unpack("<7I", m.get(STACK - 0x88 + 0x38, 28))
    start, end, callback, p1, n1, p2, n2 = transfer
    assert (start, end, p1, n1, p2, n2) == (
        desc[0],
        desc[0] + desc[1],
        desc[0],
        desc[1] // 2,
        desc[0] + 8192,
        desc[1] // 2,
    )
    assert n1 == n2 == 2048 * 1540 * 2
    # Separate second-phase fragment after ancillary tasks, before completion.
    call(0x8017CC2C, end=0x8017CD78)

    def writes(addr):
        return [
            int(value, 16) for _, op, a, value in m.trace if op == "write" and int(a, 16) == addr
        ]

    assert writes(REG + 12) == [0xB0001, 0xB0003]
    assert (
        writes(REG + 16) == [0x3207FF if shift else 0x3107FF, 0x3107FF]
        and writes(REG + 20) == [0x900603] * 2
    )
    # Normal record branch, with S5 as selected at 0x8019ed38. Skip unmodeled
    # exposure/colour computation. Verify the record and downstream table pick.
    call(0x8019F24C, end=0x8019F524, saved={18: FRAME, 21: m.word(LOW + 24), 22: 0, 23: 0})
    assert m.word(FRAME + 0xF8) == iso and m.word(FRAME + 0x9C) == {1: 1, 2: 3}[size]
    output = TEMP + 0x1000
    call(0x8015BCFC, output, FRAME, end=0x80146C9C)
    assert m.get(output + 0x134, 0x5C) == m.get(FRAME + 0x7C, 0x5C)
    lookup = call(0x80099A40, 2, output + 0x134, end=0x8009B770)
    zoom_limit = call(0x80184B94, 6, size, iso)["result"]
    assert zoom_limit == ({1: 18, 2: 31}[size] if iso == 6 else 0)
    selector = 0x251E if iso == 6 else 0x2521
    assert lookup["evr"] == [hex(selector)]
    return dict(
        iso={6: 400, 7: 800}[iso],
        size=size,
        geometry=[x, y],
        gain_index=gain,
        fixed_context=fixed,
        limit=zoom_limit,
        resource=desc,
        transfer=transfer,
        command=m.get(CMD, 0x88).hex(),
        phases=[
            (h >> 16, (h & 8191) + 1, v >> 16, (v & 8191) + 1)
            for h, v in zip(writes(REG + 16), writes(REG + 20))
        ],
        serial=[hex(v) for v in writes(REG + 88)],
        record=m.get(FRAME + 0x7C, 36).hex(),
        calibration_selector=hex(selector),
        calibration_value=m.get(EVR + selector, 1)[0],
        mmio=m.trace,
        stages=steps,
        workarounds=m.workarounds,
    )


def run():
    im = checked_source()
    cases = {}
    for fixed in (False, True):
        for size in (1, 2):
            for iso in (6, 7):
                name = f"{size}-{iso}-" + ("fixed" if fixed else "mapped")
                cases[name] = collect(im, iso, size, fixed)
    controls = thresholds()
    for fixed in ("fixed", "mapped"):
        for iso in (6, 7):
            a, b = (cases[f"{s}-{iso}-{fixed}"] for s in (1, 2))
            assert a["mmio"] == b["mmio"] and a["transfer"] == b["transfer"]
        for size in (1, 2):
            a, b = (cases[f"{size}-{i}-{fixed}"] for i in (6, 7))
            assert len(a["mmio"]) == len(b["mmio"])
            diffs = [(left, right) for left, right in zip(a["mmio"], b["mmio"]) if left != right]
            assert len(diffs) == (0 if fixed == "fixed" else 2)
            assert all(l[:3] == r[:3] and l[2] == "0xff102058" for l, r in diffs)
    shifted = collect(im, 7, 1, True, True)
    baseline = cases["1-7-fixed"]
    changed = [(a, b) for a, b in zip(baseline["mmio"], shifted["mmio"]) if a != b]
    assert len(changed) == 1 and changed[0][0][2] == "0xff102010"
    resources = []
    for group in range(7):
        ptr = struct.unpack("<I", im.read(0x80275CE8 + group * 0xB4, 4))[0]
        record = struct.unpack("<6I", im.read(ptr, 24))
        assert record[2:] == (0xC08000, 4096, 4096, 3080)
        resources.append(dict(group=group, ptr=hex(ptr), record=record))
    assert sha(checked_source().data) == sha(im.data)
    return dict(
        stock=sha(im.data),
        backend=u.__version__,
        workarounds={k: v for row in cases.values() for k, v in row["workarounds"].items()},
        scope="Synthetic register mirrors and resource grant. DMA descriptor only, never dereferenced.",
        physical=False,
        synthetic_bss="startup-cleared data 0x802a4d40..0x802a4fff on final RX page",
        positive_control=changed,
        resources=resources,
        controls=controls,
        cases=cases,
    )
