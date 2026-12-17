"""Independent byte oracles for the original NAND routines on the partial board."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.board import C2Board
from c2re.firmware import load_firmware
from c2re.hardware import ENTRIES, source_identities
from c2re.nand import ReadOnlyNand
from c2re.sparc import NativeBlocks
from unicorn import sparc_const as r


def fixture():
    # Deliberately synthetic ID 0000; not a claim about a fitted Samsung device.
    return bytes((i * 73 + i // 17) & 255 for i in range(16 * 528))


def issue(board, command, address=None):
    board.cpu.mem_write(0x17F07B6, bytes([command]))
    board.call(ENTRIES["command"])
    if address is not None:
        board.cpu.mem_write(0x17F07B3, address)
        board.call(ENTRIES["address"])


def read_bytes(board, count, *, page=False):
    start = board.BUFFER
    board.cpu.mem_write(start - 4, b"\xa5" * (count + 8))
    if page:
        board.call(ENTRIES["page"], start)
    else:
        board.call(ENTRIES["bytes"], start, count)
    if (bytes(board.cpu.mem_read(start - 4, 4)) != b"\xa5" * 4
            or bytes(board.cpu.mem_read(start + count, 4)) != b"\xa5" * 4):
        raise AssertionError("Stock read damaged buffer guard bytes")
    return bytes(board.cpu.mem_read(start, count))


def check_region(region, raw, row, artifacts=None):
    fw = load_firmware(region)
    card = ReadOnlyNand(raw, busy_polls=2)
    board = C2Board(fw, card)
    board.initialize_storage_fixture()
    result = {"image": fw.identity(), "cases": [], "status": "running",
              "driver_range": {"start": "0x15ba8", "end_exclusive": "0x16064",
                               "sha256": sha256(fw.read(0x15BA8, 0x4BC)).hexdigest()}}
    if not 0 <= row < card.pages:
        raise ValueError(f"Row {row} outside {card.pages}-page image")
    row_bytes = bytes((0, row & 255, row >> 8))
    expected_page = raw[row * 528:(row + 1) * 528]
    try:
        for name, command, column, size, expected, page in (
                ("main+OOB native page worker", 0x00, 0, 528, expected_page, True),
                ("second half of main+OOB", 0x01, 7, 265, expected_page[263:], False),
                ("spare-only", 0x50, 0, 16, expected_page[512:], False),
                ("read-ID", 0x90, 0, 2, card.identifier, False)):
            address = bytes((column,)) + row_bytes[1:]
            first_transaction = len(card.transactions)
            first_read = card.read_count
            issue(board, command, address)
            observed = read_bytes(board, size, page=page)
            cycles = [column] if command == 0x90 else [column, row & 255, row >> 8]
            expected_transaction = {"command": hex(command), "address": cycles}
            actual_transactions = card.transactions[first_transaction:]
            if actual_transactions != [expected_transaction]:
                raise AssertionError(f"{region}: {name} expected {expected_transaction}, saw {actual_transactions}")
            if card.read_count - first_read != size:
                raise AssertionError(f"{region}: {name} expected {size} NAND data reads")
            if observed != expected:
                raise AssertionError(f"{region}: {name} differs from independent raw-byte slice")
            result["cases"].append({"name": name, "bytes_compared": size,
                                    "sha256": sha256(observed).hexdigest(), "status": "passed"})
        issue(board, 0x70)
        if read_bytes(board, 1) != b"\x40":
            raise AssertionError("Expected ready, write-protected model status")
        result["cases"].append({"name": "read-only status", "status": "passed"})
        issue(board, 0xFF)
        # Stock signal polling and timer init run unchanged; reset latency is a
        # deterministic fixture, not an emulated interrupt or camera timebase.
        board.call(0x15C00)
        if not card.ready or card.mode != "idle":
            raise AssertionError("NAND reset did not settle to idle")
        result["cases"].append({"name": "reset and native ready poll", "status": "passed"})
        if card.raw != raw or card.rejected_writes:
            raise AssertionError("Read-only workflow changed card or attempted programming")
        result["status"] = "passed"
        return result
    finally:
        result["board"] = board.summary()
        if artifacts:
            trace = artifacts / f"board-{region}.json"
            trace.write_text(json.dumps({**result, "trace": board.trace}, indent=2) + "\n", encoding="utf-8")
            result["trace_file"] = trace.name


def check_logical(region, damage_bits=(), artifacts=None, *, unmapped=False):
    # All-FF halves have FF FF FF ECC in the independently validated parity
    # oracle from scripts/emulate_c2_smartmedia_ecc.py. Damage only data, not ECC.
    raw = bytearray(b"\xff" * (256 * 528))
    row = 7 * 32 + 5
    for bit in damage_bits:
        raw[row * 528 + bit // 8] ^= 1 << (bit % 8)
    board = C2Board(load_firmware(region), ReadOnlyNand(raw))
    board.initialize_storage_fixture()
    cpu = board.cpu
    for address, data in ((0x17E1CB8, (1).to_bytes(4, "big")),
                          (0x17E1CBC, (37).to_bytes(4, "big")),
                          (0x17E1CC0, board.BUFFER.to_bytes(4, "big")),
                          (0x17F0708, (1000).to_bytes(2, "big")), (0x17F079F, b"\x02"),
                          (0x17F07A2, b"\x05\x20"),
                          (0x17DDDF6, b"\xff\xff" if unmapped else b"\x00\x07")):
        cpu.mem_write(address, data)
    cpu.mem_write(board.BUFFER - 4, b"\xa5" * 536)
    cpu.reg_write(r.UC_SPARC_REG_SP, board.STACK)
    cpu.reg_write(r.UC_SPARC_REG_O7, board.SENTINEL - 8)
    shift = -0x138 if region == "japan" else 0
    arithmetic = {0xDD564 + shift: "mod", 0xDD66C + shift: "div", 0xDD700 + shift: "mod"}
    # These are actual direct-call destinations, suitable for block boundaries.
    # Stop BEFORE native recovery/program/erase, never substitute their success.
    stops = (0x17A20, 0x16274)
    runner = NativeBlocks(cpu, (*arithmetic, *stops), board.SENTINEL)
    name = "unmapped" if unmapped else f"{len(damage_bits)}-bit"
    result = {"case": name, "image": board.firmware.identity(), "status": "running"}
    try:
        entry = 0x1B01C
        for _ in range(32):
            stop = board.run_blocks(runner, entry)
            if stop not in arithmetic:
                break
            left, right = cpu.reg_read(r.UC_SPARC_REG_O0), cpu.reg_read(r.UC_SPARC_REG_O1)
            if right == 0 or left > 0x7FFFFFFF or right > 0x7FFFFFFF:
                raise RuntimeError("Division shim restricted to nonnegative signed-32 operands and nonzero divisor")
            value = left % right if arithmetic[stop] == "mod" else left // right
            board.substitutions.append({"entry": hex(stop), "operation": arithmetic[stop],
                                        "left": left, "right": right, "result": value,
                                        "reason": "Unicorn does not implement SPARClite divscc"})
            cpu.reg_write(r.UC_SPARC_REG_O0, value)
            entry = cpu.reg_read(r.UC_SPARC_REG_O7) + 8
        else:
            raise RuntimeError("Logical read exceeded the explicit boundary budget")
        expected_stop = board.SENTINEL if not damage_bits or unmapped else 0x17A20
        expected_reads = 0 if unmapped else 528 * (2 if damage_bits else 1)
        expected = b"\xff" * 512 if len(damage_bits) <= 1 or unmapped else bytes(raw[row * 528:row * 528 + 512])
        if stop != expected_stop or board.card.read_count != expected_reads:
            raise AssertionError(f"Logical {name}: stop={stop:#x}, reads={board.card.read_count}")
        if bytes(cpu.mem_read(board.BUFFER, 512)) != expected:
            raise AssertionError(f"Logical {name} data differs from byte oracle")
        if (bytes(cpu.mem_read(board.BUFFER - 4, 4)) != b"\xa5" * 4
                or bytes(cpu.mem_read(board.BUFFER + 528, 4)) != b"\xa5" * 4):
            raise AssertionError("Logical read damaged buffer guards")
        if board.card.rejected_writes or board.card.raw != bytes(raw):
            raise AssertionError("Logical fixture attempted a write or changed raw NAND")
        expected_address = [0, 229, 0]
        if any(t != {"command": "0x0", "address": expected_address} for t in board.card.transactions):
            raise AssertionError("Logical map did not produce the independently computed physical row")
        result.update(status="passed", stop=hex(stop), bytes_compared=512,
                      nand_reads=expected_reads, arithmetic_substitutions=board.substitutions,
                      semantics="stopped before recovery" if damage_bits else "returned natively")
        return result
    finally:
        runner.close()
        result["board"] = board.summary()
        if artifacts:
            trace = artifacts / f"logical-{region}-{name}.json"
            trace.write_text(json.dumps({**result, "trace": board.trace}, indent=2) + "\n", encoding="utf-8")
            result["trace_file"] = trace.name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", choices=("global", "japan"))
    parser.add_argument("--card", type=Path)
    parser.add_argument("--row", type=int, default=0)
    parser.add_argument("--artifacts", type=Path)
    args = parser.parse_args()
    source_identities()
    raw = args.card.read_bytes() if args.card else fixture()
    digest = sha256(raw).hexdigest()
    regions = (args.region,) if args.region else ("global", "japan")
    results = [check_region(region, raw, args.row, args.artifacts) for region in regions]
    logical = [check_logical(region, bits, args.artifacts) for region in regions
               for bits in ((), (22,), (22, 65))]
    logical += [check_logical(region, artifacts=args.artifacts, unmapped=True) for region in regions]
    if args.card and sha256(args.card.read_bytes()).hexdigest() != digest:
        raise RuntimeError("Raw NAND input changed during execution")
    print(json.dumps({"status": "passed", "regions": results, "synthetic_logical_checks": logical,
                      "input": {"kind": "external raw image" if args.card else "synthetic fixture",
                                "raw_sha256": digest, "row": args.row},
                      "scope": "partial initialized storage board; no full boot or physical camera execution"}))


if __name__ == "__main__":
    main()
