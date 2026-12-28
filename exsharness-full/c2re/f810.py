"""FinePix F810 SU-525. Offline, bounded, little-endian MIPS III experiments."""
from collections import deque
from hashlib import sha256
from pathlib import Path
import struct

from .firmware import ROOT

CAMERA = "Fujifilm FinePix F810"
DIGEST = "a82afc56eaaecf7b416b09cc760c157d396829932ecc2722e6c6bbe9b3ef36b7"
PACKAGE = ROOT / "fw" / "f810" / "SU525.bin"
SIZE = 0x7d0200
STACK = 0x81efff00
RETURN = 0x81fff000
# (purpose, linked start, exclusive end, package offset). Boot code after relocation.
COMMON = (("bootstrap", 0x80000000, 0x8000065c, 0xa30),
          ("kernel", 0x80010000, 0x8002c6c0, 0x10200))
APP = ("application", 0x8008d000, 0x802a4d40, 0x80200)
SERVICE = ("alternate", 0x8008d000, 0x800bc080, 0x50200)
FLASH = ("flash", 0x9f800000, 0x9ffd0000, 0x200)
CONFIG = 0x802af370
SCRATCH = 0x81000000
MASK = 0xffffffff


def check(ok, message):
    if not ok:
        raise ValueError(message)


def profile():
    return dict(camera=CAMERA, filename=PACKAGE.relative_to(ROOT).as_posix(),
                present=PACKAGE.is_file(), sha256=DIGEST, architecture="TX49 / MIPS III LE",
                commands=["info", "disasm", "run", "routines"])


def validate(data):
    check(len(data) == SIZE and data[4:11] == b"SU-525\0" and
          struct.unpack_from("<I", data, 20)[0] == len(data)-512, "Expected SU-525 service container")
    check(sha256(data).hexdigest() == DIGEST, "Unrecognized F810 service package SHA-256")
    check(struct.unpack_from("<I", data, SIZE-16)[0] == APP[2] and
          data[-2:] == b"\xaa\xaa", "Unexpected F810 application trailer")


class Image:
    def __init__(self, path=PACKAGE, *, alternate=False):
        self.path = Path(path)
        check(self.path.is_file() and self.path.stat().st_size == SIZE,
              "Supply the original SU525.bin via --firmware or the profile path")
        self.data = self.path.read_bytes()
        validate(self.data)
        self.layout = (*COMMON, SERVICE if alternate else APP, FLASH)

    def offset(self, address, size):
        for _, lo, hi, pos in self.layout:
            if 0 < size and lo <= address and address+size <= hi:
                return pos + address-lo
        raise ValueError(f"Outside one F810 image span: {address:#x}+{size:#x}")

    def read(self, address, size):
        pos = self.offset(address, size)
        return self.data[pos:pos+size]

    def identity(self):
        desc = self.data[0x2978f0:0x2978f0+119]
        check(desc == self.data[0x7e620:0x7e620+119], "F810 descriptor sets disagree")
        vendor, product = struct.unpack_from("<HH", desc, 8)
        templates = []
        for offset in (40, 80):
            configuration = desc[offset:offset+39]
            templates.append(dict(interface=configuration[14:17].hex(),
                                  type_byte=configuration[1],
                                  endpoints=[dict(address=hex(configuration[i+2]),
                                                  attributes=configuration[i+3],
                                                  max_packet=int.from_bytes(configuration[i+4:i+6], "little"))
                                             for i in (18, 25, 32)]))
        return dict(camera=CAMERA, sha256=DIGEST, size=len(self.data), pinned=True,
                    usb_templates=dict(vid_pid=f"{vendor:04X}:{product:04X}", configurations=templates),
                    package_type=int.from_bytes(self.data[:4], "little"),
                    layout={k: dict(start=hex(a), end=hex(b), file=hex(o)) for k, a, b, o in self.layout},
                    payload_sha256=sha256(self.data[512:]).hexdigest(),
                    backend="Unicorn MIPS64 R4000 LE (TX49 subset)", live=False)


def signed_va(value):
    check(0x80000000 <= value <= MASK, "Expected 32-bit kernel VA")
    return 0xffffffff00000000 | value


def physical(va):
    check(0x80000000 <= va < 0xc0000000, f"Outside KSEG0/1: {va:#x}")
    return va & 0x1fffffff


def cpu_value(value):
    check(-(1 << 31) <= value <= MASK, "Expected a 32-bit argument")
    return signed_va(value & MASK) if value & 0x80000000 else value


def contains(spans, address, size):
    return size > 0 and any(lo <= address and address+size <= hi for lo, hi in spans)


MEMORY_WIDTHS = {0x1a: 8, 0x1b: 8, 0x20: 1, 0x21: 2, 0x22: 4, 0x23: 4,
          0x24: 1, 0x25: 2, 0x26: 4, 0x27: 4, 0x28: 1, 0x29: 2,
          0x2a: 4, 0x2b: 4, 0x2c: 8, 0x2d: 8, 0x2e: 4, 0x30: 4,
          0x31: 4, 0x34: 8, 0x35: 8, 0x37: 8, 0x38: 4, 0x39: 4,
          0x3c: 8, 0x3d: 8, 0x3f: 8}

def guard_delay_store(*, virtual, write_hook):
    """Call before executing a delay-slot store with known instrumentation."""
    if virtual or write_hook:
        risk = "Unexpected bootstrap delay slot under virtual translation" if virtual else "Write hook active"
        raise RuntimeError(f"{risk}. Unicorn MIPS delay-slot store may duplicate the branch target")


def guard_stop(expected, actual):
    """Compare the explicit hook hit or a known instruction stop with the CPU."""
    if expected != actual:
        raise RuntimeError(f"Unicorn MIPS stale stop PC guard: expected {expected:#x}, "
                           f"read {actual:#x}. Discard this execution")


def guard_return(page, *, sparse):
    """Only the bounded jr ra / nop landing is qualified for a sparse stop."""
    if sparse and page[:8] != bytes.fromhex("0800e00300000000"):
        raise RuntimeError("Unicorn MIPS sparse return can fault on an empty page. "
                           "Require a bounded jr ra / nop sentinel before execution")


def execute(image, entry, *, args=(), ram=(), data=(), reads=(), stops=(RETURN,),
            stack=STACK, limit=100000, timeout_ms=1000, saved=None, io=(), service_state=False,
            payload_delay=False):
    """Fresh machine per call. No writable code, implicit device values or host calls."""
    import unicorn as uc
    from unicorn import mips_const as reg
    check(1 <= limit <= 1000000 and 1 <= timeout_ms <= 10000, "Invalid instruction/time budget")
    check(len(args) <= 4 and len(ram) <= 64 and len(data) <= 64 and len(reads) <= 64,
          "Too many arguments or memory spans")
    check(stops and entry not in stops and not entry % 4 and all(s % 4 == 0 for s in stops),
          "Distinct aligned entry and stop required")
    image.offset(entry, 4)
    if payload_delay:
        check(entry == 0x801cd754 and tuple(args) == (0xa05d0400, 0x802d359c)
              and tuple(stops) == (RETURN,) and APP in image.layout and not io,
              "Delay substitution is limited to the SU-525 payload control")
        stops = (*stops, 0x8016e6bc)
    for stop in stops:
        if stop != RETURN:
            image.offset(stop, 4)
    cpu = uc.Uc(uc.UC_ARCH_MIPS, uc.UC_MODE_MIPS64 | uc.UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(reg.UC_CPU_MIPS64_R4000)
    # Keep the R4000 MMU for direct segments. Only explicit board I/O needs a
    # virtual TLB for the TX49 high registers (not implemented on the R4000).
    if io:
        cpu.ctl_set_tlb_mode(uc.UC_TLB_VIRTUAL)
        check(entry == 0x800002ec and tuple(stops) == (0x80000504,),
              "F810 ordered I/O supports only the bootstrap selector block")
    code, writable, pages = [], [], set()
    device = deque(io)
    transfers = []
    device_pages = set()

    def translate(_, address, access, tlb, user):
        va = address & MASK
        if address != (0xffffffff00000000 | va):
            return False
        if 0x80000000 <= va < 0xc0000000:
            tlb.paddr = physical(va) & ~4095
        elif va & ~4095 in device_pages:
            tlb.paddr = va & ~4095
        else:
            return False
        tlb.perms = uc.UC_PROT_ALL
        return True

    def region(start, end, perms):
        first, last = start & ~4095, (end+4095) & ~4095
        new = range(first, last, 4096)
        check(pages.isdisjoint(new), "Mappings share a page")
        pages.update(new)
        cpu.mem_map(first, last-first, perms)

    for name, lo, hi, offset in image.layout:
        base = physical(lo)
        region(base, base+hi-lo, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        cpu.mem_write(base, image.data[offset:offset+hi-lo])
        code.append((base, base+hi-lo))
    if service_state:
        check(APP in image.layout, "Service globals require the application overlay")
        # Four data words set by 0x801e5b6c. Only allow writes to these words.
        writable.append((0x2a4500, 0x2a4510))
        cpu.mem_protect(0x2a4000, 4096, uc.UC_PROT_ALL)
    for address, size in [(0x81ef0000, 0x10000), *ram]:
        base = physical(address)
        check(0 < size and base+size <= 0x2000000, "RAM must be within 32 MiB SDRAM")
        check(not any(base < b and base+size > a for a, b in code+writable),
              "Overlapping F810 mapping or alias")
        check(base+size <= physical(RETURN), "Return page reserved")
        writable.append((base, base+size))
        # Multiple disjoint RAM objects may occupy one page, including BSS after .data.
        for page in range(base & ~4095, base+size, 4096):
            if page not in pages:
                region(page, page+4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
            elif any(a < page+4096 and b > page for a, b in code):
                cpu.mem_protect(page, 4096, uc.UC_PROT_ALL)
    check(stack % 8 == 0 and contains(writable, physical(stack)-8, 8), "Invalid stack")
    for address, value in data:
        base = physical(address)
        check(contains(writable, base, len(value)), "Data outside one RAM span")
        cpu.mem_write(base, value)
    check(sum(n for _, n in reads) <= 65536, "Readback exceeds 64 KiB")
    for address, size in reads:
        check(contains(writable, physical(address), size), "Readback outside RAM")
    for op, address, width, value in device:
        check(op in ("read", "write") and (address, width) in
              ((0xff124000, 4), (0xff12402c, 4), (0xff116050, 4), (0xb0200060, 2)) and
              0 <= value < 1 << (8*width), "Unsupported F810 peripheral transfer")
        page = (physical(address) if address < 0xc0000000 else address) & ~4095
        if page not in device_pages:
            region(page, page+4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
            device_pages.add(page)

    cpu.reg_write(reg.UC_MIPS_REG_SP, signed_va(stack))
    cpu.reg_write(reg.UC_MIPS_REG_RA, signed_va(RETURN))
    for i, value in enumerate(args):
        cpu.reg_write(reg.UC_MIPS_REG_A0+i, cpu_value(value))
    for key, value in (saved or {}).items():
        check(key in ("FP", "S0", "S1", "S2", "S3", "S4"), "Unsupported fixture register")
        cpu.reg_write(getattr(reg, "UC_MIPS_REG_"+key), cpu_value(value))

    trail = deque(maxlen=16)
    steps = 0
    reached = None

    # Unicorn 2.1.4 may repeat the branch target when a write hook sees a delay-slot
    # store. Validate MIPS III memory operands before execution without data hooks.
    widths = MEMORY_WIDTHS
    delay = None
    workarounds = {}

    def instruction(machine, address, size, user):
        nonlocal steps, reached, delay
        pc = address & MASK
        in_slot = pc == delay
        delay = None
        if address == (0xffffffff00000000 | pc) and pc in stops:
            check(not in_slot, "Cannot stop inside a delay slot")
            reached = pc
            machine.emu_stop()
            return
        check(address == signed_va(pc) and size == 4 and contains(code, physical(pc), 4)
              and not contains(writable, physical(pc), 4),
              f"Instruction outside mapped code at {pc:#x}")
        check(steps < limit, "F810 instruction budget exhausted")
        trail.append(hex(pc))
        steps += 1
        word, = struct.unpack_from("<I", image.data, image.offset(0x80000000 | physical(pc), 4))
        opcode = word >> 26
        if (opcode in (1, 2, 3, 4, 5, 6, 7, 20, 21, 22, 23)
                or opcode == 0 and word & 63 in (8, 9)
                or opcode == 17 and word >> 21 & 31 == 8):
            delay = pc+4
        # A first access in a virtual-TLB delay slot can also duplicate the
        # branch target. Every delay slot in the supported selector is a NOP.
        if in_slot and opcode in widths and (0x28 <= opcode <= 0x2e or opcode >= 0x38):
            # This private CPU installs only instruction and TLB hooks below.
            guard_delay_store(virtual=bool(io), write_hook=False)
            workarounds["MIPS delay-slot store"] = "direct MMU, instruction audit without data hooks"
        check(not (io and in_slot and word), "Unexpected bootstrap delay slot")
        if opcode not in widths:
            check(opcode < 0x20 and opcode not in (0x10, 0x12, 0x13, 0x1c, 0x1d, 0x1e, 0x1f),
                  f"Unsupported instruction {word:#010x}")
            return
        size = widths[opcode]
        base = machine.reg_read(reg.UC_MIPS_REG_0 + ((word >> 21) & 31))
        effective = (base + ((word & 65535) ^ 32768) - 32768) & ((1 << 64)-1)
        va = effective & MASK
        check(effective == signed_va(va), "Noncanonical guest pointer")
        address = physical(va) if va < 0xc0000000 else va
        write = 0x28 <= opcode <= 0x2e or opcode >= 0x38
        aligned = address & ~(size-1)
        if contains(writable, aligned, size) or (not write and contains(code, aligned, size)):
            return
        check(device, f"Unexpected {'write' if write else 'read'} at physical {address:#x}/{size}")
        op, target, width, expected = device.popleft()
        check(opcode in (0x21, 0x23, 0x25, 0x27, 0x29, 0x2b) and
              (va, size, write) == (target, width, op == "write"), "Unexpected peripheral order/width")
        if write:
            value = machine.reg_read(reg.UC_MIPS_REG_0 + ((word >> 16) & 31))
            check(value & ((1 << (size*8))-1) == expected, "Unexpected peripheral write")
        else:
            machine.mem_write(address, expected.to_bytes(size, "little"))
        transfers.append([op, hex(va), width, hex(expected)])

    if io:
        cpu.hook_add(uc.UC_HOOK_TLB_FILL, translate)
    cpu.hook_add(uc.UC_HOOK_CODE, instruction)
    # A mapped, non-executed sentinel is necessary for the before-instruction stop.
    region(physical(RETURN), physical(RETURN)+4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    # Keep the global hook and also bound the landing page. Audit the bytes
    # before execution so a later switch to a sparse stop cannot reintroduce
    # the zero-page failure.
    cpu.mem_write(physical(RETURN), struct.pack("<II", 0x03e00008, 0))
    guard_return(cpu.mem_read(physical(RETURN), 8), sparse=True)
    try:
        cpu.emu_start(signed_va(entry), 0, timeout=timeout_ms*1000)
        check(reached is not None, "Expected stop not reached (timeout or exception)")
        guard_stop(signed_va(reached), cpu.reg_read(reg.UC_MIPS_REG_PC))
        if payload_delay:
            check(reached == 0x8016e6bc and cpu.reg_read(reg.UC_MIPS_REG_A0) == 1
                  and cpu.reg_read(reg.UC_MIPS_REG_RA) == signed_va(0x801cd7bc)
                  and cpu.mem_read(physical(0x802d359c)+128, 4) == struct.pack("<I", 32),
                  "Unexpected payload delay caller, size or argument")
            workarounds["MIPS stale stop PC"] = "explicit checked task-delay stop and native return"
            reached = None
            cpu.emu_start(signed_va(0x801cd7bc), 0, timeout=timeout_ms*1000)
            check(reached == RETURN and cpu.reg_read(reg.UC_MIPS_REG_SP) == signed_va(stack),
                  "Payload checker did not restore its frame")
            guard_stop(signed_va(RETURN), cpu.reg_read(reg.UC_MIPS_REG_PC))
        if reached == RETURN:
            workarounds["MIPS sparse return"] = "bounded jr ra / nop, global hook, return hit and PC readback"
        else:
            workarounds["MIPS stale stop PC"] = "explicit instruction hook and PC readback instead of raw until"
        check(not device, "Unconsumed peripheral transfers")
    except (uc.UcError, ValueError) as error:
        raise RuntimeError(f"F810 stopped at {cpu.reg_read(reg.UC_MIPS_REG_PC):#x}: {error}, "
                           f"recent PCs {list(trail)}") from error
    names = ("V0", "V1", "A0", "A1", "A2", "A3", "SP", "RA")
    return dict(entry=hex(entry), stop=hex(reached), instructions=steps, recent=list(trail),
                registers={k.lower(): hex(cpu.reg_read(getattr(reg, "UC_MIPS_REG_"+k))) for k in names},
                readback=[cpu.mem_read(physical(a), n).hex() for a, n in reads],
                transfers=transfers, unicorn=uc.__version__,
                **({"substitutions": ["one task delay at 0x8016e6bc"]} if payload_delay else {}),
                **({"workarounds": workarounds} if workarounds else {}))


def controls(image):
    """Native function and basic-block checks with independent expected values."""
    results = {}
    for value in (0, 1, 2):
        result = execute(image, 0x801f6490, ram=[(CONFIG+0xbe, 1)],
                         data=[(CONFIG+0xbe, bytes([value]))])
        check(int(result["registers"]["v0"], 16) == value, "Incorrect mujin setting")
        results[f"setting_{value}"] = result
    for word, expected in (("FMODE", 17), ("C_DIAL+", 26), ("C_DIAL-", 27),
                           ("AUTO", 257), ("PROGRAM", 264), ("SHUTTER", 265),
                           ("APERTURE", 266), ("MANUAL", 267)):
        result = execute(image, 0x801f5a74, args=[SCRATCH, 0x80294db8],
                         ram=[(SCRATCH, 20)], data=[(SCRATCH, word.encode("ascii"))])
        check(int(result["registers"]["v0"], 16) == expected, f"Key lookup failed for {word}")
        results[word] = result
    # The service container itself is the negative control. Never construct an update.
    result = execute(image, 0x801cd24c, saved={"S0": 0xa05cf400, "S1": 0x802d359c},
                     ram=[(0xa05cf400, 132), (0x802d359c, 132)],
                     data=[(0xa05cf400, image.data[:132])], reads=[(0x802d359c, 4)],
                     stops=(0x801cd690, 0x801cd290))
    check((result["stop"], result["registers"]["v0"], result["readback"]) ==
          ("0x801cd690", "0xa", ["03000000"]), "Unexpected card header result")
    results["service_header_rejected"] = result
    table = execute(image, 0x80201604, stops=(0x8020163c,), reads=[(STACK+0xa8, 24)])
    pointers = struct.unpack("<6I", bytes.fromhex(table["readback"][0]))
    labels = [image.read(p, 4).split(b"\0")[0].decode("ascii").strip() for p in pointers]
    check(labels == ["", "80", "100", "200", "400", "800"], "Unexpected sensitivity labels")
    results["iso_table"] = dict(table, labels=labels, first_slot="separate graphic")
    return results
