"""A guarded SPARC32 BE address space for routine-level experiments."""
from hashlib import sha256
from unicorn import (UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_BLOCK, UC_HOOK_CODE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_INVALID, sparc_const as r)
from .sparc import new_cpu, Boundaries, ExecutionError, run_native_to_nop, registers

PAGE = 4096
RX = UC_PROT_READ | UC_PROT_EXEC
RW = UC_PROT_READ | UC_PROT_WRITE


def machine(fw, ram, *, sentinel=True, counted=False, counted_stop=None):
    """Page padding is absent firmware. Stop on reads or translated blocks there."""
    cpu = new_cpu()
    start, end = fw.base, fw.base + len(fw.payload)
    lo, hi = start & -PAGE, (end + PAGE - 1) & -PAGE
    cpu.mem_map(lo, hi-lo, RX)
    cpu.mem_write(start, fw.payload)
    cpu.executable_image = (start, fw.payload)

    def guard(uc, addr, size, _):
        if not start <= addr < addr + size <= end:
            raise ValueError(f"Access outside firmware at {addr:#x}+{size:#x}")

    def read_guard(uc, access, addr, size, value, data):
        guard(uc, addr, size, data)

    def counted_guard(uc, addr, size, data):
        guard(uc, addr, size, data)
        if addr != counted_stop:
            offset = addr - start
            word = int.from_bytes(fw.payload[offset:offset+4], "big")
            if word & 0xc1f80000 == 0x81c00000:
                raise ExecutionError(f"Unicorn SPARC instrumented JMPL at {addr:#x} risks an invalid "
                                     "transfer. Stop before it or use an uncounted native return")

    def invalid(uc, access, addr, size, value, data):
        raise ValueError(f"Unmapped/protected access {addr:#x}+{size}, type={access}, PC={registers(uc)['pc']}")

    cpu.hook_add(UC_HOOK_MEM_INVALID, invalid)
    if lo != start or hi != end:
        cpu.hook_add(UC_HOOK_MEM_READ, read_guard, begin=lo, end=hi-1)
        if not counted:
            cpu.hook_add(UC_HOOK_BLOCK, guard, begin=lo, end=hi-1)
    if counted:
        cpu.hook_add(UC_HOOK_CODE, counted_guard, begin=lo, end=hi-1)
    occupied = [(lo, hi)]
    total = 0
    for base, size in ram:
        total += size
        if (base % PAGE or size % PAGE or base < 0 or size <= 0 or base + size > 1 << 32
                or total > 128 << 20 or any(base < b and base + size > a for a, b in occupied)):
            raise ValueError("RAM must use disjoint 4 KiB pages within 32 bits, total at most 128 MiB")
        cpu.mem_map(base, size, RW)
        occupied.append((base, base+size))
    landing = None
    if sentinel:
        landing = 0x7ff00000
        while any(a <= landing < b for a, b in occupied):
            landing = min(a for a, b in occupied if a <= landing < b) - PAGE
        cpu.mem_map(landing, PAGE, UC_PROT_EXEC)
        cpu.mem_write(landing, bytes.fromhex("01000000") * 2)
        cpu.reg_write(r.UC_SPARC_REG_O7, landing-8)
    return cpu, landing


def execute(fw, args):
    entry, stop = args.entry, args.stop
    fw.offset(entry, 4)
    if stop is not None:
        fw.offset(stop, 4)
    if entry % 4 or (stop is not None and stop % 4) or len(args.arg) > 6:
        raise ValueError("Use aligned instruction addresses and at most six arguments")
    if not 1 <= args.timeout_ms <= 10000 or not 1 <= args.count <= 100_000_000:
        raise ValueError("Invalid timeout (1..10000 ms) or instruction budget (1..100000000)")
    ram = args.ram or [(0x7000000, 0x10000)]
    cpu, landing = machine(fw, ram, counted=stop is not None, counted_stop=stop)
    from .mmio import Transfers
    if getattr(args, "mmio", None) and fw.region != "custom":
        raise ValueError("Scripted MMIO requires --camera custom")
    ports = Transfers(cpu, getattr(args, "mmio", []))
    stack = args.stack if args.stack is not None else sum(ram[0])-0x100

    def inside(addr, size):
        if size <= 0 or not any(a <= addr and addr+size <= a+n for a, n in ram):
            raise ValueError(f"Range {addr:#x}+{size:#x} is outside declared RAM")

    inside(stack-96, 96)
    if stack % 8 or stack >= 1 << 32:
        raise ValueError("Stack must be an aligned 32-bit address")
    cpu.reg_write(r.UC_SPARC_REG_SP, stack)
    for i, value in enumerate(args.arg):
        if not 0 <= value <= 0xffffffff:
            raise ValueError("Register arguments must fit uint32")
        cpu.reg_write(getattr(r, f"UC_SPARC_REG_O{i}"), value)
    for addr, data in args.data:
        addr, data = int(addr, 0), bytes.fromhex(data)
        inside(addr, len(data))
        cpu.mem_write(addr, data)
    if sum(size for _, size in args.read) > 65536:
        raise ValueError("At most 64 KiB of readback per run")
    for addr, size in args.read:
        inside(addr, size)
    try:
        if stop is None:
            pc = run_native_to_nop(cpu, entry, landing, timeout_us=args.timeout_ms * 1000)
            mode = "native uncounted to dedicated NOP with SP check"
        else:
            runner = Boundaries(cpu, [stop])
            try:
                pc = runner.run(entry, count=args.count, timeout_us=args.timeout_ms * 1000, until=landing)
            finally:
                runner.close()
            mode = "counted stop before instruction (indirect transfers instrumentation-sensitive)"
    finally:
        if ports.fault:
            raise ports.fault
    return {"mmio": ports.check(), "mode": mode, "entry": hex(entry), "stop": hex(pc), "sentinel": hex(landing),
            "ram": ram, "initial_sp": hex(stack), "arguments": args.arg, "registers": registers(cpu),
            **({"workarounds": cpu.workarounds} if cpu.workarounds else {}),
            "readback": [{"address": hex(a), "bytes": bytes(cpu.mem_read(a, n)).hex()} for a, n in args.read],
            "scope": "Synthetic RAM, optional scripted I/O, no reset or helper replacements"}


# ID parser, post-calibration stop, ID, flag, width, calibration, checksum branch and staged file.
ROUTINES = {
    "global": (0x9299C, 0x92A2C, 0x17E1F18, 0x17F001C, 4, 0x17E2EB4,
               0x369CC, 0x36AC8, 0x36A68, 0x112540C),
    "japan": (0x92864, 0x928F4, 0x17E1F18, 0x17F001C, 4, 0x17E2EB4,
              0x369CC, 0x36AC8, 0x36A68, 0x112540C),
    "e2500": (0xBE520, 0xBE5AC, 0x47EA7A8, 0x47F17C0, 1, 0x47EB41E,
              0x42AE4, 0x42BE0, 0x42B80, 0x420F80C),
    "e4500": (0x102B70, 0x102BF8, 0x4FEA7BC, 0x4FF2BBC, 1, 0x4FEB556,
              0x49A08, 0x49AD4, 0x49AA4, 0x420F80C),
}


def routines(fw):
    from .sparc import NativeBlocks
    start, stop, ident, flag, width, cal, entry, good, bad, staging = ROUTINES[fw.region]
    sp = 0x7000f00
    stack = (sp & -PAGE, PAGE)
    flags, sums = [], []
    for text in (b"NIKON DIGITAL CAMERA", b"OLYMPUS DIGITAL CAMERA", b"DIAG=RAW",
                 b"DIAG RAW", b"RAW DIAG", b"DIAG", b"RAW", b"diag=raw", b"xDIAGxRAWx"):
        pages = {a & -PAGE for a in (ident, flag, cal)}
        cpu, end = machine(fw, [stack] + [(a, PAGE) for a in sorted(pages)])
        cpu.reg_write(r.UC_SPARC_REG_SP, sp)
        cpu.mem_write(ident, text + b"\0")
        cpu.mem_write(cal, b"\0\0")
        cpu.mem_write(flag - 1, b"\xa5" + b"\xff" * width + b"\x5a")
        runner = NativeBlocks(cpu, [stop], end)
        try:
            hit = runner.run(start, timeout_us=500_000, expected_sp=sp)
        finally:
            runner.close()
        expected = int(b"DIAG" in text and b"RAW" in text)
        observed = bytes(cpu.mem_read(flag - 1, width + 2))
        if (observed != b"\xa5" + expected.to_bytes(width, "big") + b"\x5a"
                or hit != stop or cpu.reg_read(r.UC_SPARC_REG_SP) != sp):
            raise RuntimeError("RAW flag, canary, stop or stack mismatch")
        flags.append({"id": text.decode(), "flag": expected, "stop": hex(hit)})
    for corrupt in (False, True):
        data = bytearray(fw.package)
        if corrupt:
            data[0x2060] ^= 1
        cpu, _ = machine(fw, [stack], sentinel=False)
        page = staging & -PAGE
        cpu.mem_map(page, (staging-page + len(data)+4095) & -PAGE, UC_PROT_READ)
        cpu.mem_write(staging, bytes(data))
        cpu.reg_write(r.UC_SPARC_REG_FP, sp)
        cpu.mem_write(sp-4, len(fw.payload).to_bytes(4, "big"))
        cpu.reg_write(r.UC_SPARC_REG_L0, staging + data.index(b"SUM="))
        runner = Boundaries(cpu, [good, bad])
        try:
            hit = runner.run(entry, count=len(fw.payload)*12+2000, timeout_us=45_000_000)
        finally:
            runner.close()
        parsed, computed = cpu.reg_read(r.UC_SPARC_REG_G4), cpu.reg_read(r.UC_SPARC_REG_G5)
        if hit != (bad if corrupt else good) or parsed != sum(fw.payload) or computed != sum(data[96:]):
            raise RuntimeError("SUM decision or byte oracle mismatch")
        sums.append({"changed_bit": corrupt, "parsed": parsed, "computed": computed, "stop": hex(hit)})
    return {"raw_flag": {"mode": "native block stop", "entry": hex(start), "id": hex(ident),
                         "flag": hex(flag), "width": width, "zero_halfword": hex(cal), "cases": flags,
                         "code_sha256": sha256(fw.read(start, stop-start)).hexdigest()},
            "sum": {"mode": "counted boundaries", "entry": hex(entry), "staging": hex(staging),
                    "code_sha256": sha256(fw.read(entry, bad-entry)).hexdigest(), "cases": sums},
            "stack_fixture": hex(sp), "substitutions": [],
            "scope": "ID parsing and SUM after model/length checks only. No capture, installation or flash."}
