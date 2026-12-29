"""Private SU-525 xD UI and update fixtures. No transport or disk image export.

Only for the bounded opt-in worker. Page permissions and the NOR command
device enforce the mapped spans. Pass audit=True for bounded instruction checks.
"""

import collections
import hashlib
import struct
import time
import unicorn as u
from unicorn import mips_const as r

from .f810 import (
    Image,
    physical,
    signed_va,
    cpu_value,
    STACK,
    MASK,
    execute,
    guard_delay_store,
    guard_return,
    guard_stop,
    validate,
    MEMORY_WIDTHS,
    contains,
)

if not __debug__:
    raise RuntimeError("Run F810 fixtures with assertions enabled")

START, END, BLOCK = 0x80000, 0x7D0000, 0x10000
META, UI, BUF = 0x802D359C, 0x80307980, 0xA05D0400
EXIT = 0x81FFF000
APP_ID = 0x80269058
TASK = 0x802DDB70
U32 = lambda v: struct.pack("<I", v)
sha = lambda b: hashlib.sha256(b).hexdigest()


def checked_source():
    return Image()


def identity_fragment(image):
    # Stock default copy from 0x800aadd8 and version writes at 0x800aae0c/14.
    # Simulate the published output pointer. No live identity is assumed.
    state = bytearray(image.read(0x80262830, 0x300))
    state[0x1BC:0x1BE] = b"\x01\x54"
    assert state[0x11B:0x120] == b"Y-741"
    result = execute(
        image,
        0x80139CF4,
        ram=[(0x802AF370, 0x300), (0x802D3000, 4096), (0x802F5090, 64)],
        data=[(0x802AF370, bytes(state)), (0x802D34A8, U32(0x802F5090))],
        reads=[(0x802F5090, 6), (0x802F50AB, 1)],
        stops=(0x80139EC8,),
    )
    assert bytes.fromhex(result["readback"][0]) == b"\x01\x540741"
    assert result["readback"][1] == "03"
    return result


def candidate(payload, kind=0, flags=0, model=b"0741", version=(1, 0x54)):
    """Research hypothesis only. No path, storage device or serialization to disk."""
    assert len(payload) == END
    head = bytearray(132)
    assert len(model) == 4 and flags == 0
    struct.pack_into("<I64sIIII", head, 0, kind, model, *version, ~sum(payload) & MASK, flags)
    struct.pack_into("<II", head, 124, 0, len(payload))
    return bytes(head) + payload.translate(bytes(range(255, -1, -1)))


class Flash:
    """Stock ID table and command sequences. Unknown tail is inaccessible."""

    def __init__(self, content, fault=False):
        if len(content) != END:
            raise ValueError("The simulated array must end before the protected 192 KiB")
        self._data = bytearray(content)
        self.mode = "array"
        self.pending = None
        self.unlock = None
        self.erases = []
        self.program = collections.Counter()
        self.array_reads = self.polls = 0
        self.fault = fault
        self.failed = None
        self.events = []

    @property
    def data(self):
        return bytes(self._data)

    def read(self, cpu, off, width, user):
        assert width == 2 and off % 2 == 0 and 0 <= off < END and not self.pending, (
            self.mode,
            off,
            width,
        )
        if self.mode == "id":
            assert off in (0, 2)
            return 0xB0
        if self.mode == "status":
            assert off == 0
            self.polls += 1
            return 0x80
        assert self.mode == "array"
        self.array_reads += 1
        return self._data[off] | self._data[off + 1] << 8

    def write(self, cpu, off, width, value, user):
        assert width == 2 and off % 2 == 0 and 0 <= off < END
        if not 0 <= value <= 65535:
            raise ValueError("Expected a halfword")
        if self.pending:
            cmd, addr = self.pending
            self.pending = None
            assert off == addr
            if (cmd, value, off) == (0x60, 4, 0):
                self.mode = "array"
                return
            assert START <= off < END, ("protected", hex(off), cmd)
            sector = off // BLOCK
            if cmd == 0x60:
                assert value in (1, 0xD0) and off % BLOCK == 0
                self.unlock = sector if value == 0xD0 else None
                self.events.append(["lock" if value == 1 else "unlock", sector])
            elif cmd == 0x20:
                assert self.unlock == sector and value == 0xD0 and off % BLOCK == 0
                self.program.pop(sector, None)
                self.erases.append(sector)
                self._data[off : off + BLOCK] = b"\xff" * BLOCK
            else:
                assert cmd == 0x10 and self.unlock == sector and sector in self.erases
                assert off % BLOCK == 2 * self.program[sector]
                self.program[sector] += 1
                assert self._data[off : off + 2] == b"\xff\xff"
                if self.fault and not self.failed and value != 65535:
                    self.failed = off
                else:
                    struct.pack_into("<H", self._data, off, value)
            self.mode = "status"
        elif value in (0x10, 0x20, 0x60):
            self.pending = (value, off)
        else:
            assert off == 0 and value in (0x90, 0xFF, 0x70), (hex(off), hex(value))
            self.mode = {0x90: "id", 0xFF: "array", 0x70: "status"}[value]


class Machine:
    def __init__(self, image, package, initial, *, fault=False, installed=(1, 0x53), audit=False):
        validate(image.data)
        self.deadline = time.monotonic() + 110
        self.workarounds = {
            "MIPS sparse return": "preflight jr ra / nop, hook hit, PC and restored SP",
            "MIPS stale stop PC": "explicit instruction stops, no raw until",
            "MIPS delay-slot store": "direct MMU without data hooks",
        }
        self.cpu = cpu = u.Uc(u.UC_ARCH_MIPS, u.UC_MODE_MIPS64 | u.UC_MODE_LITTLE_ENDIAN)
        cpu.ctl_set_cpu_model(r.UC_CPU_MIPS64_R4000)
        self.nor = Flash(initial, fault)
        self.file, self.pos, self.callback, self.status = package, None, None, 0
        self.calls = collections.Counter()
        self.trace, self.progress = [], []
        self.step = self.problem = None
        self.audit = dict(instructions=0, loads=0, stores=0) if audit else None
        self._code, self._ram = [], []
        for name, lo, hi, offset in image.layout:
            if name in ("kernel", "application"):
                base = physical(lo)
                self._code.append((base, base + hi - lo))
                cpu.mem_map(base, (hi - lo + 4095) & ~4095, 5)
                cpu.mem_write(base, image.read(lo, hi - lo))
        for base, size in [
            (0x2B9000, 4096),
            (0x2D3000, 4096),
            (0x2DD000, 4096),
            (0x2AF000, 4096),
            (0x2F4000, 8192),
            (0x307000, 4096),
            (0x5CF000, 4096),
            (0x5D0000, 0x7D1000),
            (0x1EF0000, 0x10000),
            (physical(EXIT), 4096),
        ]:
            if base != physical(EXIT):
                self._ram.append((base, base + size))
            cpu.mem_map(base, size, 5 if base == physical(EXIT) else 3)
        cpu.mem_write(physical(EXIT), U32(0x03E00008) + bytes(4))
        guard_return(cpu.mem_read(physical(EXIT), 8), sparse=True)
        guard_delay_store(virtual=False, write_hook=False)
        cpu.mmio_map(0x1F800000, END, self.nor.read, None, self.nor.write, None)
        self.put(0x802AF52C, bytes((*installed, 255)))
        ident = identity_fragment(image)["readback"]
        self.put(0x802F5090, bytes.fromhex(ident[0]))
        self.put(0x802F50AB, bytes.fromhex(ident[1]))
        self.put(0x802D3630, U32(0x80307C00))
        self.events = []
        for addr in [
            EXIT,
            0x800ED270,
            0x800ED3F0,
            0x800ED498,
            0x800ED53C,
            0x8016E594,
            0x8016E940,
            0x8016EA40,
            0x8016E6BC,
            0x800FDE10,
            0x800B06A0,
            0x800FC8C0,
            0x801F66E0,
            0x800E76B8,
            0x800D5DD4,
            0x8025DCC0,
            0x800E4E58,
        ]:
            cpu.hook_add(u.UC_HOOK_CODE, self.stop, begin=signed_va(addr), end=signed_va(addr))
        if audit:
            cpu.hook_add(u.UC_HOOK_CODE, self._instruction)

    def _instruction(self, cpu, address, size, _):
        """Check the access before the instruction. Never install a memory-write hook."""
        pc = address & MASK
        if size != 4 or pc & 3 or address != signed_va(pc) or not contains(self._code, physical(pc), 4):
            raise ValueError(f"Outside the xD executable image at {pc:#x}")
        self.audit["instructions"] += 1
        opword = self.word(pc)
        op = opword >> 26
        if op not in MEMORY_WIDTHS:
            if op >= 0x20 or op in (0x10, 0x12, 0x13, 0x1C, 0x1D, 0x1E, 0x1F):
                raise ValueError(f"Unqualified xD instruction {opword:#x} at {pc:#x}")
            return
        width = MEMORY_WIDTHS[op]
        base = cpu.reg_read(r.UC_MIPS_REG_0 + ((opword >> 21) & 31))
        displacement = ((opword & 65535) ^ 32768) - 32768
        effective = (base + displacement) & ((1 << 64) - 1)
        va = effective & MASK
        if effective != signed_va(va):
            raise ValueError(f"Noncanonical xD pointer {effective:#x} at {pc:#x}")
        pa = physical(va)
        # Left/right merge instructions reference the containing word or doubleword.
        if op in (0x1A, 0x1B, 0x22, 0x26, 0x2A, 0x2C, 0x2D, 0x2E):
            pa &= -width
        elif pa % width:
            raise ValueError(f"Misaligned xD access to {va:#x}/{width} at {pc:#x}")
        write = 0x28 <= op <= 0x2E or op >= 0x38
        flash = 0x1F800000 <= pa < 0x1F800000 + END and width == 2
        if not (contains(self._ram, pa, width) or flash
                or (not write and contains(self._code, pa, width))):
            raise ValueError(f"Undeclared xD access to {va:#x}/{width} at {pc:#x}")
        self.audit["stores" if write else "loads"] += 1

    def stop(self, cpu, pc, size, user):
        self.step = pc & MASK
        cpu.emu_stop()

    def put(self, a, b):
        if physical(a) + len(b) > 0x2000000:
            raise ValueError("Host staging is restricted to RAM")
        self.cpu.mem_write(physical(a), bytes(b))

    def get(self, a, n):
        return bytes(self.cpu.mem_read(physical(a), n))

    def word(self, a):
        return int.from_bytes(self.get(a, 4), "little")

    def service(self, pc, args):
        a, b, c, d = args
        self.calls[hex(pc)] += 1
        if pc == 0x8016E594:
            return 0x11
        if pc == 0x8016E6BC:
            assert a in (1, 10)
        elif pc == 0x800E4E58:
            assert a == 2 and b == 0x8013A700
        elif pc == 0x8025DCC0:
            assert a == 1
        elif pc == 0x801F66E0:
            assert 0x600 <= a <= 0x611 and b == 0
            self.events.append(["ui", hex(a)])
        elif pc == 0x800E76B8:
            assert a == 0
            self.put(b, bytes(0x38))
        elif pc == 0x800D5DD4:
            assert (a, b) == (1, 0)
        elif pc == 0x800FDE10:
            assert a in (0x821, 0x823, 0x80F, 0x102E) and b in (0, 0x1121)
            if a == 0x823:
                self.progress.append(
                    [
                        self.word(UI + 4),
                        *struct.unpack("<HH", self.get(UI + 8, 4)),
                        self.word(UI + 96),
                    ]
                )
            else:
                self.events.append(["notify", hex(a)])
        elif pc == 0x800B06A0:
            assert a == 0x1000C and b in (0, 1)
        elif pc == 0x800FC8C0:
            assert (a, b) == (2, 0x29) and self.nor.fault
        elif pc in (0x800ED270, 0x800ED498, 0x800ED53C, 0x800ED3F0):
            assert self.callback is None
            err, amount = 0, 0
            if pc == 0x800ED270:
                assert a == 0x801CDE44 and self.pos is None and c == 0
                assert self.get(b, 16) == b"A:\\FPUPDATE.DAT\0"
                self.trace.append(["open", "A:\\FPUPDATE.DAT"])
                self.pos = 0
                err = int(self.file is None)
                amount = 42
            else:
                assert b == 42 and self.pos is not None
                if pc == 0x800ED498:
                    assert (a, c, d) == (0x801CDE8C, 0, 0)
                    self.pos = None
                    self.trace.append(["close"])
                elif pc == 0x800ED53C:
                    assert a == 0x801CDE8C and d == 1
                    self.pos = c
                    self.trace.append(["seek", c])
                else:
                    assert a == 0x801CDE68
                    assert (d == BUF and c <= END) or (d == 0xA05CF400 and c == 132)
                    data = self.file[self.pos : self.pos + c]
                    self.put(d, data)
                    amount = len(data)
                    self.trace.append(["read", self.pos, c, amount])
                    self.pos += amount
            self.callback = a, err, amount
            return 42
        elif pc == 0x8016EA40:
            assert a == 0x11 and b in (1, 2)
            self.status = b
        elif pc == 0x8016E940:
            assert a == 3 and c == 0 and self.callback
            target, err, n = self.callback
            self.callback = None
            self.status = 0
            self.invoke(target, err, n)
            assert self.status == 1 + err
            self.put(b, U32(self.status))
        else:
            raise ValueError(hex(pc))
        return 0

    def invoke(self, entry, *args, secondary=False):
        cpu = self.cpu
        old = cpu.context_save()
        slot = (
            STACK - 0x8000 if secondary or entry in (0x801CDE44, 0x801CDE68, 0x801CDE8C) else STACK
        )
        cpu.reg_write(r.UC_MIPS_REG_SP, signed_va(slot))
        cpu.reg_write(r.UC_MIPS_REG_RA, signed_va(EXIT))
        for i, v in enumerate(args):
            cpu.reg_write(r.UC_MIPS_REG_A0 + i, cpu_value(v))
        pc = entry
        while True:
            if time.monotonic() >= self.deadline:
                raise TimeoutError("F810 fixture exceeded service budget")
            self.step = None
            cpu.emu_start(signed_va(pc), 0, timeout=30000000)
            if self.step is None:
                raise RuntimeError("Missing explicit F810 stop or timeout")
            guard_stop(signed_va(self.step), cpu.reg_read(r.UC_MIPS_REG_PC))
            if self.step == EXIT:
                break
            resume = cpu.reg_read(r.UC_MIPS_REG_RA) & MASK
            v = self.service(
                self.step, [cpu.reg_read(r.UC_MIPS_REG_A0 + i) & MASK for i in range(4)]
            )
            cpu.reg_write(r.UC_MIPS_REG_V0, cpu_value(v))
            pc = resume
        assert cpu.reg_read(r.UC_MIPS_REG_SP) == signed_va(slot)
        result = cpu.reg_read(r.UC_MIPS_REG_V0) & MASK
        cpu.context_restore(old)
        return result

    def init(self):
        assert self.invoke(0x800AC254, APP_ID, 0x80269030) == 0
        desc = [struct.unpack("<II", self.get(0x802B9410 + i * 8, 8)) for i in range(135)]
        assert desc == [(0xBF800000 + i * BLOCK, BLOCK) for i in range(127)] + [
            (0xBFFF0000 + i * 8192, 8192) for i in range(8)
        ]

    def summary(self):
        return dict(
            workarounds=self.workarounds,
            physical=False,
            scope="native xD task, synthetic file, queue and NOR timings, sparse stops",
            events=self.events,
            file=self.trace,
            calls=dict(self.calls),
            stages=self.progress,
            mode=self.nor.mode,
            reads=self.nor.array_reads,
            polls=self.nor.polls,
            erased=self.nor.erases,
            halfwords=dict(self.nor.program),
            locks=self.nor.events,
            fault=self.nor.failed,
            after=sha(self.nor.data),
            parsed=self.get(META, 132).hex(),
        )


def boot_copy(flash):
    """Run the actual relocated bootstrap copy path after the normal-image decision."""
    cpu = u.Uc(u.UC_ARCH_MIPS, u.UC_MODE_MIPS64)
    cpu.ctl_set_cpu_model(r.UC_CPU_MIPS64_R4000)
    cpu.mem_map(0, 0x1000, 5)
    cpu.mem_write(0, bytes(flash[0x830:0xE8C]))
    cpu.mem_map(0x10000, 0x1000, 5)
    cpu.mem_write(0x10000, bytes(flash[0x10000:0x11000]))
    cpu.mem_map(0x8D000, 0x218000, 3)
    cpu.mem_map(0x1EFF000, 4096, 3)
    cpu.mem_map(0x1F800000, END, 1)
    cpu.mem_write(0x1F800000, bytes(flash))
    for k in (r.UC_MIPS_REG_FP, r.UC_MIPS_REG_SP):
        cpu.reg_write(k, signed_va(STACK))
    cpu.mem_write(physical(STACK) + 0x20, U32(0x80010000))
    assert flash[-2:] == b"\xaa\xaa" and flash[-16:-12] == U32(0x802A4D40)
    target = signed_va(0x80010000)
    hits = []

    def reached(machine, pc, size, user):
        hits.append(pc)
        machine.emu_stop()

    # This is a mapped non-zero kernel entry, not a synthetic empty return page.
    assert any(cpu.mem_read(0x10000, 4096))
    cpu.hook_add(u.UC_HOOK_CODE, reached, begin=target, end=target)
    cpu.emu_start(signed_va(0x800004A0), 0, timeout=5000000)
    assert hits == [target]
    guard_stop(target, cpu.reg_read(r.UC_MIPS_REG_PC))
    copy = cpu.mem_read(0x8D000, 0x217D40)
    assert copy == flash[START : START + len(copy)]
    return dict(stop="0x80010000", bytes=len(copy), sha256=sha(copy))


EVENT, ROOT_STATE, COLUMN = 0x802F50F4, 0x802F48A0, 0x802F493A


class Flow(Machine):
    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.queue = []
        self.put(0x802D362C, U32(0x80307C40))
        self.put(0x802F5E6F, b"\0")
        for pc in (
            0x8025E190,
            0x800FE1E0,
            0x800FDD5C,
            0x800FE754,
            0x8016EE58,
            0x800EFBF0,
            0x80093348,
            0x80093738,
            0x800AA780,
            0x800D0124,
        ):
            self.cpu.hook_add(u.UC_HOOK_CODE, self.stop, begin=signed_va(pc), end=signed_va(pc))

    def half(self, a):
        return int.from_bytes(self.get(a, 2), "little")

    def service(self, pc, args):
        a, b, c, d = args
        if pc == 0x800FE1E0:
            assert (a, b, c) == (17, 45, 0x1061)
            self.queue.append(("ack", c))
        elif pc == 0x800FDD5C:
            assert (a, b, c) == (83, 0x7FFFFFFF, 0)
        elif pc == 0x800FE754:
            assert a in range(0x600, 0x604) and b == (8 if a == 0x600 else 2)
            self.queue.append(("task", a, self.get(c, b)))
        elif pc == 0x800E4E58:
            assert a in (1, 2) and b == 0x8013A700
            self.queue.append(("callback", b))
        elif pc == 0x800EFBF0:
            assert a == 0x8013A61C
            self.queue.append(("callback", a))
        elif pc == 0x8016EE58:
            assert a == 1 and self.half(b) in (0x1110, 0xA700)
            self.queue.append(("task", self.half(b), b""))
        elif pc == 0x800FDE10 and a == 0x80F:
            self.queue.append(("ack", b))
            self.events.append(["notify", hex(a)])
        elif pc in (0x8025E190, 0x80093348, 0x80093738, 0x800AA780, 0x800D0124):
            self.events.append(["stub", hex(pc)])
        else:
            return super().service(pc, args)
        return 0

    def send(self, key, token=0, flag=0):
        self.put(EVENT, U32(key) + U32(token) + U32(flag))
        self.invoke(0x80211730)
        self.events.append(
            [
                "input",
                hex(key),
                hex(token),
                flag,
                self.half(ROOT_STATE),
                self.half(ROOT_STATE + 2),
                self.half(COLUMN),
            ]
        )
        return self.half(COLUMN)

    def pump(self):
        for _ in range(20):
            if not self.queue:
                return
            kind, v, *data = self.queue.pop(0)
            if kind == "ack":
                self.send(0x80F, v)
            elif kind == "callback":
                self.events.append([kind, hex(v)])
                self.invoke(v)
            else:
                self.events.append([kind, hex(v), data[0].hex()])
                self.put(0x802D3460, U32(v))
                if data[0]:
                    self.put(
                        {
                            0x600: 0x802D3578,
                            0x602: 0x802D3582,
                            0x603: 0x802D3584,
                            0x601: 0x802D3580,
                        }[v],
                        data[0],
                    )
                self.invoke(0x8011FCF8)
        raise AssertionError("queue did not drain")

    def start(self, adapter=True, disp=True):
        self.init()
        # Use the stock defaults unless testing the disabled bit.
        assert self.get(0x802F50AB, 1) == bytes([3])
        if not disp:
            self.put(0x802F50AB, bytes([1]))
        for i in range(19):
            self.put(0x802F517A + 2 * i, struct.pack("<H", 0x1000 + 16 * i + int(i == 0)))
        self.send(0xD, flag=0 if adapter else 128)
        assert self.get(0x802F5E6F, 1) == bytes([int(adapter)])
        self.send(0x2F)
        self.send(0x80F, 0x1001)
        self.pump()
        if disp:
            assert self.half(ROOT_STATE) == 7 and self.half(COLUMN) == 2
            assert self.word(0x802D3634) == UI and self.half(0x802D3452) == 0
            assert [v[1] for v in self.events if v[0] == "task"] == [
                "0x600",
                "0x1110",
                "0xa700",
                "0x602",
                "0x1110",
            ]
        else:
            assert self.half(COLUMN) == 0 and not self.trace

    def apply(self):
        assert [self.send(k) for k in (6, 3, 3)] == [4, 5, 6]
        assert self.queue == [("task", 0x603, bytes.fromhex("2111"))]
        self.pump()
        return self.word(UI + 96)


CASES = (
    "stock",
    "change",
    "restore",
    "missing",
    "service",
    "target",
    "same",
    "invalid-version",
    "size",
    "short",
    "checksum",
    "drop",
    "cancel",
    "type1",
    "offset",
    "decoded-marker",
    "ineligible",
    "disabled-bit",
)
MARKS = [0x288EB0, 0x400040, 0x7CFFC0]  # synthetic data differences, no executable patch


def case(name):
    """Run a fixed offline scenario in an isolated worker (see checks/test_F2.py)."""
    if name not in CASES:
        raise ValueError("Unknown xD case")
    image = checked_source()
    stock = image.data[512:]
    test = bytearray(stock)
    for i in MARKS:
        test[i] ^= 1
    test = bytes(test)
    source = test if name == "restore" else stock
    desired = test if name in ("change", "drop") else stock
    old = (1, 0x55) if name == "restore" else (1, 0x53)
    new = {"same": old, "invalid-version": (1, 0x5A), "change": (1, 0x55)}.get(name, (1, 0x54))
    data = candidate(
        desired,
        kind=int(name == "type1"),
        model=b"F810" if name == "target" else b"0741",
        version=new,
    )
    if name == "size":
        data = data[:128] + U32(END + 1) + data[132:]
    if name == "short":
        data = data[:-1]
    if name == "offset":
        data = data[:124] + U32(8) + data[128:132] + bytes(8) + data[132:]
    if name == "checksum":
        data = data[:-1] + bytes([data[-1] ^ 1])
    if name == "missing":
        data = None
    if name == "service":
        data = image.data
    if name == "decoded-marker":
        data = data[:84] + bytes(range(1, 41)) + data[124:]
    m = Flow(image, data, source, fault=name == "drop", installed=old)
    m.start(adapter=name != "ineligible", disp=name != "disabled-bit")
    if name == "disabled-bit":
        assert not m.nor.erases and m.nor.data == stock
        return dict(case=name, gate="no UPDATE", **m.summary())
    allowed = m.send(3) == 3
    gate = {
        "missing": 0x603,
        "service": 0x606,
        "target": 0x606,
        "same": 0x605,
        "size": 0x607,
        "invalid-version": 0x607,
        "ineligible": 0x604,
    }.get(name, 0x608)
    assert m.events[-2] == ["ui", hex(gate)] and allowed == (gate == 0x608), (name, m.events)
    info = dict(
        case=name,
        source=sha(source),
        input=sha(data) if data else None,
        installed=list(old),
        advertised=list(new),
        gate=hex(gate),
    )
    if name == "decoded-marker":
        assert m.get(META, 132) == data[:132]
    if not allowed:
        assert m.word(UI + 96) == {"missing": 2, "service": 10, "size": 3}.get(name, 0)
    elif name in ("type1", "decoded-marker"):
        assert m.word(UI + 12) == int(name == "type1")
    elif name == "cancel":
        assert m.send(3) == 8 and m.events[-2] == ["ui", "0x602"]
    else:
        status = m.apply()
        assert status == {"short": 3, "checksum": 5, "drop": 7}.get(name, 0), (status, m.events)
        info["status"] = status
        if status:
            assert m.events[-1] == ["notify", "0x102e"]
        else:
            assert m.events[-3] == ["notify", "0x80f"]
            assert m.trace[4][1] == (140 if name == "offset" else 132)
            assert m.get(BUF, END) == desired
            assert m.nor.data == desired and m.nor.mode == "array"
            assert [p[2] for p in m.progress if p[0] == 3 and p[2]] == list(range(1, 118))
            assert m.progress[-1] == [4, 117, 117, 0]
            info["bootstrap"] = boot_copy(m.nor.data)
            assert m.half(COLUMN) == 8 and m.events[-2] == ["ui", "0x60d"]
    diff = [i // BLOCK for i in MARKS]
    changed = diff if name in ("change", "restore") else diff[:1] if name == "drop" else []
    assert m.nor.erases == changed and dict(m.nor.program) == dict.fromkeys(changed, BLOCK // 2)
    assert m.nor.data[:START] == stock[:START] and len(m.nor.data) == len(stock) == END
    if not changed:
        assert m.nor.data == source
    if name == "drop":
        assert m.nor.failed and m.nor.data != desired
    if name == "restore":
        assert m.nor.data == stock
    info.update(m.summary())
    return info
