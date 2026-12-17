"""Validate the stock Olympus SmartMedia ECC routines against a parity model."""

from random import Random

from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn.sparc_const import (
    UC_SPARC_REG_I0, UC_SPARC_REG_O0, UC_SPARC_REG_O1, UC_SPARC_REG_O2,
    UC_SPARC_REG_SP,
)

from inspect_c2_firmware import LOAD_BASE, VERSIONS
from c2re.firmware import load_firmware
from c2re.sparc import Boundaries, new_cpu, step_delay


CALCULATE = 0x164D4
CALCULATE_RETURN = 0x165C8
CORRECT = 0x165D0
CORRECT_RETURN = 0x16A44
ECC_RAM = 0x17E1C78
ECC_COUNTER = 0x17F07AC
INPUT = 0x200000
STORED_ECC = INPUT + 0x100
STACK = 0x201000
PAGE_SIZE = 0x1000


def parity_pairs(index, width):
    return sum(1 << (2 * bit + ((index >> bit) & 1)) for bit in range(width))


ROW_PAIRS = tuple(parity_pairs(row, 8) for row in range(256))
COLUMN_PAIRS = tuple(parity_pairs(column, 3) << 2 for column in range(8))


def smartmedia_ecc(data):
    """Three-byte Hamming ECC for 256 bytes, using SmartMedia row-byte order."""
    if len(data) != 256:
        raise ValueError("SmartMedia ECC requires exactly 256 data bytes")
    row_parity = 0
    column_xor = 0
    for index, value in enumerate(data):
        column_xor ^= value
        if value.bit_count() & 1:
            row_parity ^= ROW_PAIRS[index]
    column_parity = 0
    for index, pair in enumerate(COLUMN_PAIRS):
        if column_xor & (1 << index):
            column_parity ^= pair
    return bytes((0xFF ^ (row_parity & 0xFF), 0xFF ^ (row_parity >> 8), 0xFF ^ column_parity))


def flipped(data, *bit_offsets):
    result = bytearray(data)
    for bit_offset in bit_offsets:
        byte, bit = divmod(bit_offset, 8)
        result[byte] ^= 1 << bit
    return bytes(result)


class FirmwareEcc:
    def __init__(self, payload):
        self.cpu = new_cpu()
        self.cpu.mem_map(LOAD_BASE, (len(payload) + PAGE_SIZE - 1) & -PAGE_SIZE)
        self.cpu.mem_write(LOAD_BASE, payload)
        self.cpu.mem_protect(LOAD_BASE, (len(payload) + PAGE_SIZE - 1) & -PAGE_SIZE,
                             UC_PROT_READ | UC_PROT_EXEC)
        self.cpu.mem_map(INPUT, 2 * PAGE_SIZE)
        self.cpu.mem_map(ECC_RAM & -PAGE_SIZE, PAGE_SIZE)
        self.cpu.mem_map(ECC_COUNTER & -PAGE_SIZE, PAGE_SIZE)
        self.cpu.reg_write(UC_SPARC_REG_SP, STACK + PAGE_SIZE - 128)
        self.initial = self.cpu.context_save()
        self.boundaries = Boundaries(self.cpu, [CALCULATE_RETURN, CORRECT_RETURN])

    def calculate(self, data, slot=0):
        if len(data) != 256 or slot not in (0, 1):
            raise ValueError("ECC requires 256 bytes and slot 0 or 1")
        self.cpu.context_restore(self.initial)
        self.cpu.mem_write(INPUT, data)
        self.cpu.reg_write(UC_SPARC_REG_O0, INPUT)
        self.cpu.reg_write(UC_SPARC_REG_O1, slot)
        if self.boundaries.run(CALCULATE, count=5000) != CALCULATE_RETURN:
            raise RuntimeError("ECC calculation did not reach its return")
        # Run the return delay slot by itself to execute the final ECC store.
        step_delay(self.cpu, CALCULATE_RETURN)
        return bytes(self.cpu.mem_read(ECC_RAM + 3 * slot, 3))

    def correct(self, data, stored_ecc, slot=0):
        if len(stored_ecc) != 3:
            raise ValueError("Stored ECC must be exactly three bytes")
        self.calculate(data, slot)
        self.cpu.context_restore(self.initial)
        self.cpu.mem_write(STORED_ECC, stored_ecc)
        self.cpu.mem_write(ECC_COUNTER, b"\0")
        for register, value in ((UC_SPARC_REG_O0, INPUT), (UC_SPARC_REG_O1, STORED_ECC),
                                (UC_SPARC_REG_O2, slot)):
            self.cpu.reg_write(register, value)
        if self.boundaries.run(CORRECT, count=1500) != CORRECT_RETURN:
            raise RuntimeError("ECC correction did not reach its return")
        return (self.cpu.reg_read(UC_SPARC_REG_I0), bytes(self.cpu.mem_read(INPUT, 256)),
                bytes(self.cpu.mem_read(STORED_ECC, 3)), self.cpu.mem_read(ECC_COUNTER, 1)[0])


def check_firmware(payload):
    firmware = FirmwareEcc(payload)
    origin = bytes(256)
    encoded = smartmedia_ecc(origin)
    assert encoded == b"\xff" * 3
    assert firmware.calculate(origin) == firmware.calculate(b"\xff" * 256) == encoded
    assert firmware.correct(origin, encoded) == (0, origin, encoded, 0)
    for bit in range(2048):
        data = flipped(origin, bit)
        slot = bit & 1
        assert firmware.calculate(data, slot) == smartmedia_ecc(data), f"Parity vector {bit}"
        assert firmware.correct(data, encoded, slot) == (1, origin, encoded, 0), f"Data bit {bit}"
    random = Random(0xC2D230)
    for _ in range(64):
        data = random.randbytes(256)
        encoded = smartmedia_ecc(data)
        assert firmware.calculate(data) == encoded, "Patterned data parity"
        positions = random.sample(range(2048), 2)
        assert firmware.correct(flipped(data, positions[0]), encoded) == (1, data, encoded, 0)
        damaged = flipped(data, *positions)
        result, actual, _, count = firmware.correct(damaged, encoded)
        assert (result, actual, count) == (2, damaged, 0), "Two data bits must remain uncorrected"
    for bit in range(24):
        result, actual, new_ecc, count = firmware.correct(data, flipped(encoded, bit))
        assert (result, actual, new_ecc, count) == (0, data, encoded, int(bit not in (16, 17)))


def main():
    for region, version in VERSIONS.items():
        payload = load_firmware(region).payload
        check_firmware(payload)
        print(f"{region}: 2,048 single-data-bit positions, 64 patterned pairs and 24 ECC-bit positions passed")


if __name__ == "__main__":
    main()
