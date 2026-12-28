"""COOLPIX application relocation and command traces on fresh SPARC CPUs.

No NOR array is present. Writes go to a command recorder. The status polls,
physical geometry, program/verify and recovery path are deliberately absent.
"""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, sparc_const as r

from .firmware import load_firmware
from .sparc import Boundaries, new_cpu


@dataclass(frozen=True)
class Layout:
    linked: int
    end: int
    copy: int
    ram: int
    worker: int
    erase: int


LAYOUTS = {
    "e2500": Layout(0x3B4D4, 0x3BC68, 0x3BCA8, 0x0439F800, 0x3BB28, 0x3B72C),
    "e4500": Layout(0x40C6C, 0x41404, 0x41444, 0x043F7800, 0x412C4, 0x40D28),
}
STATE = 0x420F800
STACK = 0x7000F00


def _relocate(fw, layout):
    """Run only the stock word-copy loop, before the cache and priority calls."""
    cpu = new_cpu()
    cpu.mem_map(fw.base, (len(fw.payload) + 4095) & -4096, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_write(fw.base, fw.payload)
    cpu.mem_map(layout.ram & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    length = layout.end - layout.linked
    guard = bytes([0xA5]) * 16
    cpu.mem_write(layout.ram - 16, guard + bytes(length) + guard)
    stop = layout.copy + 0x74
    runner = Boundaries(cpu, [stop])
    try:
        runner.run(layout.copy, count=10000, timeout_us=500000)
        worker = cpu.reg_read(r.UC_SPARC_REG_L1)
        copied = bytes(cpu.mem_read(layout.ram - 16, length + 32))
        if (
            worker != layout.ram + layout.worker - layout.linked
            or copied != guard + fw.read(layout.linked, length) + guard
        ):
            raise RuntimeError("Nikon RAM relocation, worker pointer or guard mismatch")
        return copied[16:-16], worker
    finally:
        runner.close()


class Commands:
    """Bounded write-only halfword sink. No fictitious ready status."""

    def __init__(self):
        self.rows = []

    def read(self, cpu, offset, size, user):
        raise RuntimeError(f"Unmodeled Nikon flash read at {offset:#x}")

    def write(self, cpu, offset, size, value, user):
        if size != 2 or offset % 2 or len(self.rows) >= 160:
            raise RuntimeError("Invalid or excessive Nikon flash commands")
        self.rows.append([offset, value])


def inspect_update(region, length=None):
    if region not in LAYOUTS:
        raise ValueError("A pinned Nikon profile is required")
    fw = load_firmware(region)
    if length is None:
        length = len(fw.payload)
    if type(length) is not int or not 1 <= length <= 0x200000:
        raise ValueError("Unsupported synthetic length")
    layout = LAYOUTS[region]
    code, worker = _relocate(fw, layout)
    cpu = new_cpu()
    cpu.mem_map(layout.ram & -4096, 4096, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_write(layout.ram, code)
    cpu.mem_map(STATE & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_write(STATE, pack(">III", length, 0x10000, STATE + 0x6C))
    cpu.reg_write(r.UC_SPARC_REG_SP, STACK)
    sink = Commands()
    cpu.mmio_map(0, 0x200000, sink.read, None, sink.write, None)

    def relocated(addr):
        return layout.ram + addr - layout.linked

    # Capture all erase selectors independently of the later size branch.
    if region == "e2500":
        cpu.mem_map(0x47EC000, 4096, UC_PROT_READ | UC_PROT_WRITE)
        helper, stop, poll = map(relocated, (0x3B590, 0x3B8B0, 0x3B644))
    else:
        stop = relocated(0x40F28)
    program, oversize, marker_call = worker + 0x78, worker + 0xC8, worker + 0xF8
    breaks = [stop, program, oversize, marker_call]
    if region == "e2500":
        breaks.extend([helper, poll])
    runner = Boundaries(cpu, breaks)
    try:
        pc = relocated(layout.erase)
        for _ in range(32):
            hit = runner.run(pc, count=1024, timeout_us=500000)
            if hit == stop:
                break
            if region != "e2500" or hit != helper:
                raise RuntimeError("Unexpected erase boundary")
            # Sample one command train, then resume at the next call site.
            # No polling, status reply, erase or helper return is inferred.
            context = cpu.context_save()
            pc = cpu.reg_read(r.UC_SPARC_REG_O7) + 8
            sample = Boundaries(cpu, [poll])
            try:
                # The outer helper entry hook would intercept its own first instruction.
                runner.close()
                sample.run(helper, count=128, timeout_us=500000)
            finally:
                sample.close()
            cpu.context_restore(context)
            runner = Boundaries(cpu, breaks)
        else:
            raise RuntimeError("Selector enumeration exceeded the fixture limit")
        hit = runner.run(worker + 0x34, count=64, timeout_us=500000)
        if hit not in (program, oversize):
            raise RuntimeError("Unexpected size decision")
        upper = cpu.reg_read(r.UC_SPARC_REG_O3)
        count = cpu.reg_read(r.UC_SPARC_REG_L3)
        if runner.run(worker + 0xD4, count=32, timeout_us=500000) != marker_call:
            raise RuntimeError("Missing completion marker call")
        selectors = [addr for addr, value in sink.rows if value in (0x30, 0x50)]
        return dict(
            region=region,
            relocated=layout.ram,
            size=len(code),
            worker=worker,
            sha256=sha256(code).hexdigest(),
            marker=cpu.reg_read(r.UC_SPARC_REG_O0),
            marker_value=cpu.reg_read(r.UC_SPARC_REG_O1),
            marker_isolated=True,
            upper=upper,
            halfwords=count,
            fits=hit == program,
            commands=sink.rows,
            erase_selectors=selectors,
            physical=False,
            flash_programmed=False,
            geometry_verified=False,
            workarounds=cpu.workarounds,
            scope="Independent post-erase length branch and marker argument fragments. No NOR reads or erase.",
        )
    finally:
        runner.close()
