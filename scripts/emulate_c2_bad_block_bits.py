"""Run the original SmartMedia status-byte helper without camera hardware."""

from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn.sparc_const import UC_SPARC_REG_I0, UC_SPARC_REG_O0, UC_SPARC_REG_SP

from inspect_c2_firmware import LOAD_BASE, VERSIONS
from c2re.firmware import load_firmware
from c2re.sparc import Boundaries, new_cpu


ENTRY = 0x16414
END = 0x16470
RETURN_INSTRUCTION = 0x16468
STACK = 0x200000
PAGE_SIZE = 0x1000


def run_helper(code, status):
    machine = new_cpu()
    page = ENTRY & ~(PAGE_SIZE - 1)
    machine.mem_map(page, PAGE_SIZE)
    machine.mem_write(ENTRY, code)
    machine.mem_protect(page, PAGE_SIZE, UC_PROT_READ | UC_PROT_EXEC)
    machine.mem_map(STACK, PAGE_SIZE)
    machine.reg_write(UC_SPARC_REG_SP, STACK + PAGE_SIZE - 128)
    machine.reg_write(UC_SPARC_REG_O0, status)
    # Unicorn 2.1.4 reached an invalid PC after this ret/restore pair. Measure
    # the genuine computed result in the callee window before the return.
    Boundaries(machine, [RETURN_INSTRUCTION]).run(ENTRY, count=256)
    return machine.reg_read(UC_SPARC_REG_I0)


def main():
    for region, version in VERSIONS.items():
        payload = load_firmware(region).payload
        code = payload[ENTRY - LOAD_BASE:END - LOAD_BASE]
        for status in range(256):
            actual = run_helper(code, status)
            expected = min(4, (status ^ 0xFF).bit_count())
            if actual != expected:
                raise AssertionError(f"{region} {status:#04x}: expected {expected}, got {actual}")
        print(f"{region}: original SPARC helper at {ENTRY:#x} matched all 256 input bytes")


if __name__ == "__main__":
    main()
