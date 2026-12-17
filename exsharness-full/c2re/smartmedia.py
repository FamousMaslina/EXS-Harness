"""Custom immutable card inputs and stock logical-sector reads.

Logical disk images are explicitly translated by the host into a synthetic
NAND fixture with OOB/ECC. Raw images retain their original bytes; mapping is
reconstructed conservatively from agreeing OOB labels. Neither is reset boot.
"""
from functools import lru_cache
from hashlib import sha256
import json
from struct import pack
from unicorn import sparc_const as r
from .board import C2Board
from .nand import ReadOnlyNand, DeviceError
from .sparc import NativeBlocks

# 512+16-byte organizations checked against the stock 0x18240 geometry table.
# MiB, pages/block, zones, logical blocks/zone; 256-byte-page parts omitted.
PROFILES = {0xE5: (4, 16, 1, 500), 0xE6: (8, 16, 1, 1000),
            0x73: (16, 32, 1, 1000), 0x75: (32, 32, 2, 1000),
            0x76: (64, 32, 4, 1000), 0x79: (128, 32, 8, 1000)}


def ecc(data):
    """Independent SmartMedia parity oracle; second half is stored first in OOB."""
    if len(data) != 256:
        raise ValueError("ECC requires 256 bytes")
    rows = columns = 0
    for index, value in enumerate(data):
        columns ^= value
        if value.bit_count() & 1:
            rows ^= sum(1 << (2 * bit + ((index >> bit) & 1)) for bit in range(8))
    parity = 0
    for bit in range(8):
        if columns & (1 << bit):
            parity ^= sum(1 << (2 * j + ((bit >> j) & 1)) for j in range(3)) << 2
    return bytes((255 ^ (rows & 255), 255 ^ (rows >> 8), 255 ^ parity))


def correct_half(data, stored):
    """Return decoded bytes and whether the half-page or its ECC had an error."""
    # Stock firmware excludes the low two reserved bits of the final ECC byte.
    stored = stored[:2] + bytes((stored[2] | 3,))
    delta = bytes(calculated ^ expected for calculated, expected in zip(ecc(data), stored, strict=True))
    if sum(value.bit_count() for value in delta) <= 1:
        return data, any(delta)  # No error, or one bit in the ECC itself.
    rows = int.from_bytes(delta[:2], "little")
    columns = delta[2] >> 2
    if ((rows ^ (rows >> 1)) & 0x5555 != 0x5555
            or (columns ^ (columns >> 1)) & 0x15 != 0x15):
        return None, False
    offset = sum(((rows >> (2 * i + 1)) & 1) << i for i in range(8))
    bit = sum(((columns >> (2 * i + 1)) & 1) << i for i in range(3))
    corrected = data[:offset] + bytes((data[offset] ^ (1 << bit),)) + data[offset + 1:]
    return (corrected, True) if ecc(corrected) == stored else (None, False)


def label(lba):
    value = 0x1000 | (lba << 1)
    return (value | (value.bit_count() & 1)).to_bytes(2, "big")


@lru_cache(maxsize=4096)
def physical_page(data, logical_block):
    address = label(logical_block)
    return data + b"\xff" * 6 + address + ecc(data[256:]) + address + ecc(data[:256])


class CardImage:
    def __init__(self, data, *, format="logical", identifier=None):
        self.source = bytes(data)
        data = self.source
        self.format = format
        if format not in ("logical", "raw"):
            raise ValueError("Card format must be logical or raw")
        stride = 512 if format == "logical" else 528
        if not data or len(data) % stride or len(data) > 262144 * stride:
            raise ValueError("Card image must contain complete sectors/pages, at most 128 MiB of main data")
        if identifier is None:
            candidates = []
            for code, (mib, ppb, zones, blocks) in PROFILES.items():
                if (format == "raw" and len(data) == mib * 2048 * 528
                        or format == "logical" and len(data) // 512 <= ppb * zones * blocks):
                    candidates.append((mib, code))
            if not candidates:
                raise ValueError("No supported NAND profile fits this image; raw inputs require complete arrays")
            identifier = bytes((0xEC, min(candidates)[1]))
            self.id_origin = "host-selected capacity fixture; not a measured card ID"
        else:
            identifier = bytes(identifier)
            self.id_origin = "explicit user fixture; not a measured card ID"
        if len(identifier) != 2 or identifier[1] not in PROFILES:
            raise ValueError("Unsupported two-byte NAND ID; supported device codes: e5 e6 73 75 76 79")
        self.identifier = identifier
        self.mib, self.ppb, self.zones, self.blocks = PROFILES[identifier[1]]
        self.sectors = self.ppb * self.zones * self.blocks
        self.mapping = {}
        if format == "raw":
            if len(data) != self.mib * 2048 * 528:
                raise ValueError("Raw array length disagrees with NAND ID geometry")
            self.raw = self.source
            self._map_raw()
        else:
            if len(data) // 512 > self.sectors:
                raise ValueError("Logical disk exceeds NAND profile's translated capacity")
            raw = bytearray(b"\xff" * (self.mib * 2048 * 528))
            for block in range((len(data) // 512 + self.ppb - 1) // self.ppb):
                zone, logical = divmod(block, self.blocks)
                physical = logical + 1  # Reserve first block in each zone; no fabricated CIS.
                self.mapping[block] = physical
                for page in range(self.ppb):
                    lba = block * self.ppb + page
                    sector = data[lba * 512:(lba + 1) * 512].ljust(512, b"\xff")
                    row = (zone * 1024 + physical) * self.ppb + page
                    raw[row * 528:(row + 1) * 528] = physical_page(sector, logical)
            self.raw = bytes(raw)
        self.input_sectors = len(data) // 512 if format == "logical" else self.sectors

    def _map_raw(self):
        self.bad_blocks = []
        for absolute in range(self.mib * 2048 // self.ppb):
            zone, block = divmod(absolute, 1024)
            first = absolute * self.ppb
            oobs = [self._oob(first + p) for p in (0, 1)]
            if any(oob[5] != 255 for oob in oobs):
                self.bad_blocks.append(absolute)
                continue
            labels = {self._raw_label(oob, first + p) for p, oob in enumerate(oobs)} - {None}
            if len(labels) > 1:
                raise ValueError(f"Inconsistent OOB logical labels at physical block {absolute}")
            logical = next(iter(labels), None)
            for row in range(first + 2, first + self.ppb):
                other = self._raw_label(self._oob(row), row)
                if other is not None and other != logical:
                    raise ValueError(f"Inconsistent OOB logical label at physical row {row}")
            if logical is None:
                continue
            key = zone * self.blocks + logical
            if key in self.mapping:
                raise ValueError(f"Ambiguous duplicate logical block {key}; recovery policy required")
            self.mapping[key] = block

    def _oob(self, row):
        start = row * 528 + 512
        return self.raw[start:start + 16]

    def _raw_label(self, oob, row):
        first, second = oob[6:8], oob[11:13]
        if first == second == b"\xff\xff":
            return None
        if first != second:
            raise ValueError(f"Conflicting OOB address copies at physical row {row}")
        value = int.from_bytes(first, "big")
        logical = (value & 0x7FE) >> 1
        if value & 0xF800 != 0x1000 or value.bit_count() & 1 or logical >= self.blocks:
            raise ValueError(f"Invalid OOB address/parity at physical row {row}")
        return logical

    def row(self, lba):
        if not 0 <= lba < self.input_sectors:
            raise ValueError("Logical sector outside supplied card image")
        block, page = divmod(lba, self.ppb)
        physical = self.mapping.get(block)
        if physical is None:
            raise DeviceError(f"Logical block {block} is unmapped in raw image")
        row = (block // self.blocks * 1024 + physical) * self.ppb + page
        if self.format == "raw" and self._raw_label(self._oob(row), row) is None:
            raise DeviceError(f"Unlabeled raw page at physical row {row}; cannot read LBA {lba}")
        return row

    def _sector_oracle(self, row):
        page = self.raw[row * 528:(row + 1) * 528]
        data = page[:512]
        if self.format == "logical":
            return data, False
        first, first_error = correct_half(data[:256], page[525:528])
        second, second_error = correct_half(data[256:], page[520:523])
        if first is None or second is None:
            return None, False
        return first + second, first_error or second_error

    def expected(self, lba):
        result, _ = self._sector_oracle(self.row(lba))
        if result is None:
            raise DeviceError(f"Uncorrectable raw ECC at LBA {lba}")
        return result

    def identity(self):
        return {"format": self.format, "source_bytes": len(self.source),
                "source_sha256": sha256(self.source).hexdigest(),
                "nand_id": self.identifier.hex(), "id_origin": self.id_origin,
                "mib": self.mib, "pages_per_block": self.ppb, "zones": self.zones,
                "input_sectors": self.input_sectors, "mapped_blocks": len(self.mapping),
                "bad_blocks": getattr(self, "bad_blocks", []),
                "translation": "host logical-to-NAND/OOB/ECC fixture" if self.format == "logical"
                               else "original raw pages; conservative host OOB map reconstruction",
                "read_only": True}


class NativeCard:
    DEST = C2Board.BUFFER
    TRANSACTION_BUDGET = 25_000_000
    RECOVERY = 0x17A20

    def __init__(self, firmware, image, *, trace_path=None):
        self.image = image
        self.firmware = firmware
        self.reads = []
        self.cache = {}
        self.retired_fixtures = []
        self.retired_accesses = 0
        self.restart_fixture = False
        self.trace_events = 0
        self.trace_digest = sha256()
        self.closed = False
        self._open_fixture()
        self.trace_stream = trace_path.open("x", encoding="utf-8", newline="\n") if trace_path else None

    def _open_fixture(self):
        firmware, image = self.firmware, self.image
        remaining = self.TRANSACTION_BUDGET - self.retired_accesses
        if remaining <= 0:
            raise DeviceError("Card session exhausted its cumulative MMIO budget")
        self.board = board = C2Board(firmware, ReadOnlyNand(image.raw, identifier=image.identifier,
                                                          row_cycles=3 if image.mib >= 64 else 2),
                                    transaction_budget=remaining)
        board.initialize_storage_fixture()
        board.cpu.mem_write(0x17E1C80, pack(">I", board.BUFFER))
        # Native command/address/data and geometry selection; no callee substitution.
        from .board_checks import issue, read_bytes
        issue(board, 0x90, bytes(3))
        actual = read_bytes(board, 2)
        if actual != image.identifier:
            raise AssertionError("Native ID transfer differs")
        if board.call(0x18240) != 0:
            raise ValueError("Stock firmware rejected NAND ID")
        observed = bytes(board.cpu.mem_read(0x17F079F, 10))
        if (observed[0], observed[3], observed[4], observed[6], observed[8], observed[9]) != (
                image.zones, image.ppb.bit_length() - 1, image.ppb, image.ppb, 1, image.mib):
            raise AssertionError(f"Stock NAND geometry disagrees with profile: {observed.hex()}")
        board.cpu.mem_write(0x17DDDF4, b"\xff" * 16000)
        for logical, physical in image.mapping.items():
            board.cpu.mem_write(0x17DDDF4 + logical * 2, pack(">H", physical))
        board.cpu.mem_write(0x17E1CC0, pack(">I", board.BUFFER))
        shift = -0x138 if firmware.region == "japan" else 0
        self.arithmetic = {0xDD564 + shift: "mod", 0xDD66C + shift: "div", 0xDD700 + shift: "mod"}
        self.runner = NativeBlocks(board.cpu, (*self.arithmetic, self.RECOVERY, 0x16274), board.SENTINEL)
        self.generation = board.fixture_generation

    def summary(self):
        result = self.board.summary()
        if self.retired_fixtures:
            result["retired_fixtures"] = self.retired_fixtures
            result["mmio_transactions_all_fixtures"] = self.retired_accesses + self.board.accesses
        return result

    def _flush_trace(self):
        for event in self.board.trace:
            line = json.dumps(event, separators=(",", ":")) + "\n"
            self.trace_digest.update(line.encode("utf-8"))
            if self.trace_stream:
                self.trace_stream.write(line)
            self.trace_events += 1
        self.board.trace.clear()

    def close(self):
        if self.closed:
            return
        self.runner.close()
        self._flush_trace()
        if self.trace_stream:
            self.trace_stream.close()
            self.trace_stream = None
        self.closed = True

    def read_sector(self, lba):
        if self.closed:
            raise DeviceError("Card session is closed")
        self.board._check_execution()
        if self.generation != self.board.fixture_generation:
            raise DeviceError("Card session invalidated by board reinitialization")
        try:
            return self._read_sector(lba)
        except Exception as exc:
            if self.board.fault is None:
                self.board.fault = {"op": "card-read", "lba": lba, "error": str(exc)}
            raise

    def _read_sector(self, lba):
        if lba in self.cache:
            return self.cache[lba]
        if len(self.reads) >= 40000:
            raise DeviceError("Card session exceeded 40000 unique-sector budget")
        row = self.image.row(lba)
        expected, needs_correction = self.image._sector_oracle(row)
        if self.restart_fixture:
            self.runner.close()
            self.retired_fixtures.append(self.board.summary())
            self.retired_accesses += self.board.accesses
            self._open_fixture()
            self.restart_fixture = False
        board, cpu = self.board, self.board.cpu
        board._check_execution()
        cpu.mem_write(self.DEST - 4, b"\xa5" * 536)
        cpu.mem_write(0x17E1CB4, b"\x20\x00\x00\x00" + pack(">II", 1, lba))
        for register, value in ((r.UC_SPARC_REG_SP, board.STACK),
                                (r.UC_SPARC_REG_O7, board.SENTINEL - 8),
                                (r.UC_SPARC_REG_O0, 1), (r.UC_SPARC_REG_O1, lba),
                                (r.UC_SPARC_REG_O2, self.DEST), (r.UC_SPARC_REG_O3, 1)):
            cpu.reg_write(register, value)
        start = len(board.card.transactions)
        before = board.card.read_count
        entry = 0x1D65C
        for _ in range(32):
            stop = board.run_blocks(self.runner, entry)
            if stop == board.SENTINEL or stop == self.RECOVERY and needs_correction:
                break
            if stop not in self.arithmetic:
                raise DeviceError(f"Native card read reached recovery/write boundary {stop:#x}; LBA {lba}")
            left, right = cpu.reg_read(r.UC_SPARC_REG_O0), cpu.reg_read(r.UC_SPARC_REG_O1)
            if not 0 <= left <= 0x7FFFFFFF or not 1 <= right <= 0x7FFFFFFF:
                raise DeviceError("Division helper operands outside validated positive range")
            value = left % right if self.arithmetic[stop] == "mod" else left // right
            board.substitutions.append({"entry": hex(stop), "operation": self.arithmetic[stop],
                                        "left": left, "right": right, "result": value,
                                        "reason": "unsupported SPARClite divscc"})
            cpu.reg_write(r.UC_SPARC_REG_O0, value)
            entry = cpu.reg_read(r.UC_SPARC_REG_O7) + 8
        else:
            raise DeviceError("Native sector read exceeded boundary budget")
        value = bytes(cpu.mem_read(self.DEST, 512))
        transactions = board.card.transactions[start:]
        cycles = [0] + list(row.to_bytes(board.card.row_cycles, "little"))
        status = cpu.reg_read(r.UC_SPARC_REG_O0)
        corrected = stop == self.RECOVERY
        if corrected:
            # The two pinned images call recovery from this exact read path.
            # Keep the corrected RAM result, then discard the stopped fixture.
            valid_exit = (cpu.reg_read(r.UC_SPARC_REG_O7) == 0x1B740 and status == 1
                          and board.storage_gate == 1 and board.phase == 0)
        else:
            valid_exit = not needs_correction and status & 0xF == 0 and board.storage_gate == 0
        attempts = 2 if corrected else 1
        if (not valid_exit or value != expected or board.card.rejected_writes
                or transactions != [{"command": "0x0", "address": cycles}] * attempts
                or board.card.read_count - before != 528 * attempts
                or bytes(cpu.mem_read(self.DEST - 4, 4)) != b"\xa5" * 4
                or bytes(cpu.mem_read(self.DEST + 528, 4)) != b"\xa5" * 4):
            raise AssertionError(f"Native logical read disagrees with card/transaction/guard oracle at LBA {lba}")
        record = {"lba": lba, "row": row, "sha256": sha256(value).hexdigest()}
        if corrected:
            record.update(outcome="native ECC corrected in RAM; stopped before recovery",
                          native_stop=hex(stop), page_reads=attempts)
            self.restart_fixture = True
        self.reads.append(record)
        self.cache[lba] = value
        self._flush_trace()
        return value
