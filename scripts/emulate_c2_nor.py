"""Trace NOR command selection and verify configuration checksums offline."""

from random import Random
from struct import iter_unpack, pack, unpack_from

from unicorn import UC_HOOK_MEM_WRITE
from unicorn.sparc_const import (
    UC_SPARC_REG_I0, UC_SPARC_REG_O0, UC_SPARC_REG_O1, UC_SPARC_REG_O2,
    UC_SPARC_REG_O7, UC_SPARC_REG_PC, UC_SPARC_REG_SP,
)

from inspect_c2_firmware import LOAD_BASE, VERSIONS
from c2re.firmware import load_firmware
from c2re.sparc import Boundaries, new_cpu as create_cpu, split_jmpl


FLASH_SIZE = 0x100000
UPDATER_ROM = 0x2F380
UPDATER_RAM = 0x120D400
STAGING = 0x1125400
STAGED_PAYLOAD = STAGING + 0x6C
STACK_TOP = 0x200F80
ARRAY_ERASE = 0x17F31CC
IDENTITY = 0xFA000
CALIBRATION = 0xF8000
UPDATE_MARKER = 0xFC000
PIL_HELPERS = (0x2C5E8, 0x2C598)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def relocate(address):
    return UPDATER_RAM + address - UPDATER_ROM


def new_cpu(payload):
    cpu = create_cpu()
    cpu.mem_map(0, FLASH_SIZE)
    cpu.mem_write(LOAD_BASE, payload)
    cpu.mem_map(0x200000, 0x1000)
    cpu.mem_map(STAGING & ~0xFFF, 0x1000)
    cpu.mem_map(UPDATER_RAM & ~0xFFF, 0x2000)
    cpu.reg_write(UC_SPARC_REG_SP, STACK_TOP)
    cpu.mem_write(UPDATER_RAM, payload[UPDATER_ROM - LOAD_BASE:0x2FA58 - LOAD_BASE])
    destination, source, size = unpack_from(">III", payload, len(payload) - 0x1C)
    require((destination, size) == (0x17F2DC8, 0x6D8), "Unexpected SOLYMPUS startup copy record")
    cpu.mem_map(destination & ~0xFFF, 0x2000)
    cpu.mem_write(destination, payload[source - LOAD_BASE:source - LOAD_BASE + size])
    return cpu


def stop_at(cpu, addresses):
    cpu.c2_boundaries = Boundaries(cpu, addresses)


def run_to_boundary(cpu, address, boundaries, count=5000):
    pc = cpu.c2_boundaries.run(address, count=count)
    require(pc in boundaries, f"Execution stopped outside a checkpoint at {pc:#x}")
    return pc


def erase_writes(payload, entry, stop, argument):
    cpu = new_cpu(payload)
    cpu.mem_write(STAGING + 4, pack(">I", argument))
    cpu.reg_write(UC_SPARC_REG_O0, argument)
    writes = []

    def record(_cpu, _kind, address, size, value, _data):
        writes.append((address, size, value))

    cpu.hook_add(UC_HOOK_MEM_WRITE, record, begin=0, end=FLASH_SIZE - 1)
    stop_at(cpu, (stop,))
    run_to_boundary(cpu, entry, (stop,))
    return writes, cpu.reg_read(UC_SPARC_REG_I0)


def check_erase(payload):
    # Capture halfword command writes before the first status poll. The flat
    # Unicorn memory is a sink for those writes and models no NOR behavior.
    stock, _ = erase_writes(payload, relocate(0x2F43C), relocate(0x2F57C), LOAD_BASE)
    unlock = [(0x4AAAA, 2, 0xAA), (0x45554, 2, 0x55)]
    expected = [*unlock, (0x4AAAA, 2, 0x80), *unlock]
    expected.extend((address, 2, 0x30) for address in range(LOAD_BASE, CALIBRATION, 0x10000))
    require(stock == expected, f"Unexpected application sector selections: {stock!r}")
    rejected, result = erase_writes(payload, relocate(0x2F43C), relocate(0x2F6E0), 0xF7FFF)
    require(not rejected and result == 0, "Upper-bound erase selector did not stop without writes")

    unlock = [(0xFAAAA, 2, 0xAA), (0xF5554, 2, 0x55)]
    for target in (CALIBRATION, CALIBRATION + 0x200, IDENTITY, UPDATE_MARKER):
        writes, _ = erase_writes(payload, ARRAY_ERASE, ARRAY_ERASE + 0x4C, target)
        expected = [*unlock, (0xFAAAA, 2, 0x80), *unlock, (target, 2, 0x30)]
        require(writes == expected, f"Unexpected startup erase command for {target:#x}")


def check_worker(payload, program_succeeds=True):
    cpu = new_cpu(payload)
    cpu.mem_write(STAGING, pack(">III", len(payload), LOAD_BASE, STAGED_PAYLOAD))
    erase, program, word, tail_ret = map(relocate, (0x2F43C, 0x2F80C, 0x2F6E8, 0x2F910))
    transfer = relocate(0x2FA48)
    boundaries = (erase, program, word, tail_ret, transfer, LOAD_BASE)
    stop_at(cpu, boundaries)
    requests = []
    entry = relocate(0x2F918)
    for _ in range(32):
        pc = run_to_boundary(cpu, entry, boundaries)
        if pc == LOAD_BASE:
            status = cpu.reg_read(UC_SPARC_REG_O0)
            break
        if pc in (tail_ret, transfer):
            # Explicitly split the return or the final register-indirect call.
            entry = split_jmpl(cpu, pc)
            continue
        args = tuple(cpu.reg_read(reg) for reg in (UC_SPARC_REG_O0, UC_SPARC_REG_O1, UC_SPARC_REG_O2))
        arg_count = {erase: 0, program: 3, word: 2}[pc]
        if program_succeeds and pc == program and args[0] == 0xF7FFC:
            require(bytes(cpu.mem_read(args[1], 4)) == bytes(4), "Expected zero in tail staging word")
        requests.append((pc, *args[:arg_count]))
        entry = cpu.reg_read(UC_SPARC_REG_O7) + 8
        cpu.reg_write(UC_SPARC_REG_O0, int(pc != program or program_succeeds))
    else:
        raise RuntimeError("Update worker exceeded boundary limit")

    attempt = [(erase,), (program, LOAD_BASE, STAGED_PAYLOAD, (len(payload) + 1) // 2)]
    if program_succeeds:
        expected = [*attempt, (program, 0xF7FFC, requests[2][2], 2), (word, UPDATE_MARKER, 0xAAAA)]
        require(status == 0 and requests == expected, f"Unexpected stock update sequence: {requests!r}")
    else:
        require(status == 0 and requests == attempt * 8,
                f"Unexpected payload-program failure sequence: status={status:#x}, calls={requests!r}")


def checksum_call(payload, entry, return_site, sector, data):
    cpu = new_cpu(payload)
    cpu.mem_write(sector, bytes(data))
    cpu.reg_write(UC_SPARC_REG_O0, sector)
    boundaries = (*PIL_HELPERS, return_site)
    stop_at(cpu, boundaries)
    # Bypass only the two interrupt-priority functions. No interrupts run here.
    for _ in range(3):
        pc = run_to_boundary(cpu, entry, boundaries)
        if pc == return_site:
            return cpu.reg_read(UC_SPARC_REG_I0)
        cpu.reg_write(UC_SPARC_REG_O0, 0)
        entry = cpu.reg_read(UC_SPARC_REG_O7) + 8
    raise RuntimeError("Configuration checksum returned unexpectedly")


def check_config(payload):
    body = Random(0xC2).randbytes(0x3FC)
    checksum = sum(word for word, in iter_unpack(">H", body))
    data = pack(">I", checksum) + body
    damaged = bytearray(data)
    damaged[0x3FF] ^= 1
    for sector in (CALIBRATION, IDENTITY):
        require(checksum_call(payload, 0x41360, 0x413D0, sector, data) == checksum,
                "Configuration checksum did not match the halfword sum")
        require(checksum_call(payload, 0x41250, 0x412E0, sector, data) == 1,
                "Configuration checksum validator rejected the fixture")
        require(checksum_call(payload, 0x41250, 0x412E0, sector, damaged) == 0,
                "Configuration checksum validator ignored the last covered byte")
        require(checksum_call(payload, 0x41250, 0x412E0, sector, data + b"\x01") == 1,
                "Configuration checksum validator read beyond the documented range")


def main():
    for region, version in VERSIONS.items():
        payload = load_firmware(region).payload
        check_erase(payload)
        check_worker(payload)
        check_worker(payload, program_succeeds=False)
        check_config(payload)
        print(f"{region}: NOR command selection, updater requests and configuration checksums passed")


if __name__ == "__main__":
    main()
