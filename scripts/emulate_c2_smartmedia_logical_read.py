"""Run the original SmartMedia logical read worker up to recovery or return."""

from operator import floordiv, mod
from random import Random
from struct import pack

from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn.sparc_const import (
    UC_SPARC_REG_O0, UC_SPARC_REG_O1, UC_SPARC_REG_O7, UC_SPARC_REG_SP,
)

from emulate_c2_smartmedia_ecc import CALCULATE_RETURN, CORRECT_RETURN, flipped, smartmedia_ecc
from inspect_c2_firmware import LOAD_BASE, VERSIONS
from c2re.firmware import load_firmware
from c2re.sparc import Boundaries, new_cpu, split_jmpl


LOGICAL_READ = 0x1B01C
RECOVER_CALL = 0x1B740
LOGICAL_RETURN = 0x1B760
NAND_IO = (0x15CE8, 0x15E10, 0x15FDC)
READ_PAGE = NAND_IO[-1]
NATIVE_LEAF_RETURNS = (CALCULATE_RETURN,)
NATIVE_WINDOWED_RETURNS = (0x16468, 0x164CC, CORRECT_RETURN)
PAGE_BUFFER = 0x200000
PAGE_BYTES = 528
STACK_TOP = 0x201F80
BLOCK_MAP = 0x17DDDF4
EXPECTED_ADDRESS_CYCLES = b"\x00\xe5\x00"
DATA = Random(2).randbytes(512)
OOB = (bytes.fromhex("ff ff ff ff ff ff 10 02") + smartmedia_ecc(DATA[256:])
       + bytes.fromhex("10 02") + smartmedia_ecc(DATA[:256]))


def run_worker(payload, arithmetic, lba, physical_block, read_samples):
    cpu = new_cpu()
    cpu.mem_map(LOAD_BASE, (len(payload) + 0xFFF) & ~0xFFF)
    cpu.mem_write(LOAD_BASE, payload)
    cpu.mem_protect(LOAD_BASE, (len(payload) + 0xFFF) & ~0xFFF, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(PAGE_BUFFER, 0x2000)
    cpu.mem_map(0x17DD000, 0x14000)
    cpu.reg_write(UC_SPARC_REG_SP, STACK_TOP)

    # Slot 0, 32 pages per erase block, two synthetic zones, one sector requested.
    map_index = (lba // 32000) * 1000 + (lba % 32000) // 32
    for address, value in (
        (0x17E1CB8, pack(">I", 1)), (0x17E1CBC, pack(">I", lba)),
        (0x17E1CC0, pack(">I", PAGE_BUFFER)), (0x17F0708, pack(">H", 1000)),
        (0x17F07B9, b"\x40"), (0x17F079F, b"\x02"), (0x17F07A2, b"\x05\x20"),
        (0x17F07A7, b"\x01"), (BLOCK_MAP + 2 * map_index, pack(">H", physical_block)),
    ):
        cpu.mem_write(address, value)

    ends = (RECOVER_CALL, LOGICAL_RETURN)
    boundaries = (*NAND_IO, *arithmetic, *NATIVE_LEAF_RETURNS, *NATIVE_WINDOWED_RETURNS, *ends)
    runner = Boundaries(cpu, boundaries)

    address_cycles = []
    next_pc = LOGICAL_READ
    for _ in range(64):
        pc = runner.run(next_pc, count=25000)
        if pc in ends:
            return (pc, tuple(address_cycles), bytes(cpu.mem_read(0x17F07AC, 2)),
                    bytes(cpu.mem_read(PAGE_BUFFER, PAGE_BYTES)))
        if pc not in boundaries:
            raise RuntimeError(f"Unexpected stop at {pc:#x}")

        if pc == READ_PAGE:
            sample_index = len(address_cycles)
            if sample_index >= len(read_samples):
                raise RuntimeError("Logical worker issued an unexpected NAND read")
            address_cycles.append(bytes(cpu.mem_read(0x17F07B3, 3)))
            cpu.mem_write(cpu.reg_read(UC_SPARC_REG_O0), read_samples[sample_index] + OOB)
        if pc in arithmetic:
            left = cpu.reg_read(UC_SPARC_REG_O0)
            right = cpu.reg_read(UC_SPARC_REG_O1)
            cpu.reg_write(UC_SPARC_REG_O0, arithmetic[pc](left, right))

        # Unicorn 2.1.4 needs the SPARC indirect return and its delay slot split.
        if pc in (*NATIVE_LEAF_RETURNS, *NATIVE_WINDOWED_RETURNS):
            next_pc = split_jmpl(cpu, pc)
        else:
            next_pc = cpu.reg_read(UC_SPARC_REG_O7) + 8
    raise RuntimeError("Logical worker exceeded the boundary limit")


def check_worker(payload, arithmetic):
    one_bit = flipped(DATA, 22)
    two_bits = flipped(DATA, 22, 65)
    cases = (
        ("clean", 37, 7, (DATA,), LOGICAL_RETURN, 0, DATA),
        ("zone 1", 32037, 7, (DATA,), LOGICAL_RETURN, 0, DATA),
        ("transient one-bit error", 37, 7, (one_bit, DATA), LOGICAL_RETURN, 0, DATA),
        ("persistent one-bit error", 37, 7, (one_bit, one_bit), RECOVER_CALL, 1, DATA),
        ("persistent two-bit error", 37, 7, (two_bits, two_bits), RECOVER_CALL, 2, two_bits),
        ("unmapped block", 37, 0xFFFF, (), LOGICAL_RETURN, 0, b"\xff" * PAGE_BYTES),
    )
    for name, lba, block, samples, expected_pc, error_count, main in cases:
        pc, address_cycles, errors, page = run_worker(payload, arithmetic, lba, block, samples)
        expected = (expected_pc, (EXPECTED_ADDRESS_CYCLES,) * len(samples), bytes((0, error_count)))
        if (pc, address_cycles, errors) != expected or page[:len(main)] != main:
            raise RuntimeError(f"Unexpected {name} result at {pc:#x}: {address_cycles!r}, {errors.hex()}")
    return len(cases)


def main():
    for region, version in VERSIONS.items():
        payload = load_firmware(region).payload
        shift = -0x138 if region == "japan" else 0
        # Unicorn lacks the SPARClite divscc instruction used by these leaf helpers.
        arithmetic = {0xDD564 + shift: mod, 0xDD66C + shift: floordiv, 0xDD700 + shift: mod}
        print(f"{region}: {check_worker(payload, arithmetic)} SmartMedia logical-read cases passed")


if __name__ == "__main__":
    main()
