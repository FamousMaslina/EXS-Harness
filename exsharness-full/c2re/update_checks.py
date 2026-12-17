"""Native stock SUM gate and RAM updater, bounded before application re-entry."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.board import C2Board
from c2re.firmware import load_firmware
from c2re.nand import ReadOnlyNand
from c2re.nor import ApplicationNor
from c2re.sparc import Boundaries, NativeBlocks, new_cpu
from unicorn import UC_PROT_EXEC, UC_PROT_READ, sparc_const as r

STAGING = 0x1125400
ROM = 0x2F380
RAM = 0x120D400
STOP = RAM + 0x2FA44 - ROM  # Actual branch target, before status/indirect call.


def require(value, message):
    if not value:
        raise RuntimeError(message)


def checksum_gate(fw, *, corrupt=False):
    # Enter AFTER model/length parsing, retaining that exact limitation.
    board = C2Board(fw, ReadOnlyNand(bytes(528)))
    board.initialize_storage_fixture()
    data = bytearray(fw.package)
    if corrupt:
        data[0x60 + 0x2000] ^= 1
    package_base = STAGING + 0xC
    cpu = board.cpu
    cpu.mem_write(package_base, bytes(data))
    cpu.reg_write(r.UC_SPARC_REG_FP, board.STACK)
    cpu.mem_write(board.STACK - 4, pack(">I", len(fw.payload)))
    cpu.reg_write(r.UC_SPARC_REG_L0, package_base + data.index(b"SUM="))
    with_boundaries = Boundaries(cpu, (0x36AC8, 0x36A68))
    try:
        stop = with_boundaries.run(0x369CC, count=len(fw.payload) * 12 + 2000)
    finally:
        with_boundaries.close()
    accepted = stop == 0x36AC8
    parsed, computed = cpu.reg_read(r.UC_SPARC_REG_G4), cpu.reg_read(r.UC_SPARC_REG_G5)
    expected = sum(data[0x60:])
    require(computed == expected and accepted != corrupt, "Native update SUM branch disagrees with byte-sum oracle")
    require(parsed == sum(fw.payload), "Native SUM decimal parser disagrees with pinned header")
    return {"entry": "0x369cc", "stop": hex(stop), "accepted": accepted,
            "corrupt_payload_bit": corrupt, "parsed_sum": parsed, "computed_sum": computed,
            "execution": "counted boundary; no calls/returns or helper substitutions on this fragment",
            "scope": "SUM parsing/comparison only; model/length and card filesystem precede entry"}


def synthetic_nor():
    # Unknown installed boot/calibration bytes are NOT presented as a dump.
    data = bytearray((i * 13 + (i >> 8) * 7) & 255 for i in range(ApplicationNor.SIZE))
    data[ApplicationNor.MARKER:ApplicationNor.MARKER + 2] = b"\xff\xff"
    return bytes(data)


def native_update(fw, original, *, stuck_busy=False, timeout_us=20000000):
    nor = ApplicationNor(original, stuck_busy=stuck_busy)
    cpu = new_cpu()
    cpu.mem_map(C2Board.RAM_BASE, C2Board.RAM_SIZE)
    cpu.mem_map(C2Board.SENTINEL, 0x1000)
    cpu.mem_write(C2Board.SENTINEL, bytes.fromhex("01000000") * 2)
    cpu.mem_protect(C2Board.SENTINEL, 0x1000, UC_PROT_EXEC)
    copied = fw.read(ROM, 0x2FA58 - ROM)
    cpu.mem_write(RAM, copied)
    # Protect the relocated page after host initialization.
    cpu.mem_protect(RAM & ~0xFFF, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_write(STAGING, pack(">III", len(fw.payload), 0x10000, STAGING + 0x6C))
    cpu.mem_write(STAGING + 0x6C, fw.payload)
    cpu.reg_write(r.UC_SPARC_REG_SP, C2Board.STACK)
    error = []

    def read(uc, address, size, _data):
        try:
            return nor.read(address, size)
        except Exception as exc:
            error.append(exc)
            uc.emu_stop()
            return 0

    def write(uc, address, size, value, _data):
        try:
            nor.write(address, size, value)
        except Exception as exc:
            error.append(exc)
            uc.emu_stop()

    cpu.mmio_map(0, nor.SIZE, read, None, write, None)
    runner = NativeBlocks(cpu, (STOP,), C2Board.SENTINEL)
    try:
        hit = runner.run(RAM + 0x2F918 - ROM, timeout_us=timeout_us)
        require(hit == STOP, "Native updater did not reach the pre-transfer block")
    finally:
        runner.close()
        if error:
            raise error[0]
    status = cpu.reg_read(r.UC_SPARC_REG_L1)
    require(status == 0, f"Native updater reported status {status:#x}")
    expected = bytearray(original)
    expected[0x10000:0xF8000] = b"\xff" * 0xE8000
    expected[0x10000:0x10000 + len(fw.payload)] = fw.payload
    expected[0xF7FFC:0xF8000] = bytes(4)
    # The stock marker helper refuses to program a non-erased halfword.
    if original[0xFC000:0xFC002] == b"\xff\xff":
        expected[0xFC000:0xFC002] = b"\xaa\xaa"
    require(nor.data == expected, "Updated NOR differs from independent whole-array oracle")
    require(nor.erased == list(range(0x10000, 0xF0001, 0x10000)), "Unexpected native erase selection")
    return bytes(nor.data), {"image": fw.identity(), "native_status": status,
            "entry": hex(RAM + 0x2F918 - ROM), "stop": hex(STOP),
            "copied_code_sha256": sha256(copied).hexdigest(), "device": nor.summary(),
            "whole_array_oracle": "passed", "boot_calibration_settings_preserved": True,
            "marker_was_erased": original[0xFC000:0xFC002] == b"\xff\xff",
            "execution": "native RAM worker, calls/returns/delay slots; block stop before final status/transfer",
            "substitutions": [], "scope": "host-applied relocation; no cache/ASI setup, card/USB transport or application reboot"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--region", choices=("global", "japan"))
    parser.add_argument("--nor", type=Path)
    args = parser.parse_args()
    original = args.nor.read_bytes() if args.nor else synthetic_nor()
    before = sha256(original).hexdigest()
    cases = []
    for region in ((args.region,) if args.region else ("global", "japan")):
        fw = load_firmware(region)
        gates = [checksum_gate(fw, corrupt=bad) for bad in (False, True)]
        result, record = native_update(fw, original)
        filename = f"updated-{region}.nor.bin"
        (args.artifacts / filename).write_bytes(result)
        record.update(checksum_cases=gates, artifact=filename,
                      input_kind="external dump copy" if args.nor else "synthetic patterned NOR, not installed boot/calibration")
        (args.artifacts / f"update-{region}.json").write_text(json.dumps(record, indent=2) + "\n")
        cases.append(record)
    if args.nor:
        require(sha256(args.nor.read_bytes()).hexdigest() == before, "External NOR input changed")
    print(json.dumps({"cases": cases, "host_input_sha256": before,
                      "claim": "offline update model; original files never programmed"}))


if __name__ == "__main__":
    main()
