"""Immutable small-page NAND model; no program/erase implementation or writeback."""
from hashlib import sha256


class DeviceError(RuntimeError):
    pass


class ReadOnlyViolation(DeviceError):
    pass


class ReadOnlyNand:
    PAGE_DATA = 512
    PAGE_SPARE = 16
    PAGE_SIZE = 528
    SAFE_COMMANDS = (0x00, 0x01, 0x50, 0x90, 0x70, 0xFF)

    def __init__(self, raw, *, identifier=b"\x00\x00", busy_polls=2, row_cycles=2):
        self.raw = bytes(raw)
        self.identifier = bytes(identifier)
        if row_cycles not in (2, 3):
            raise ValueError("Require two or three row address cycles")
        if (not self.raw or len(self.raw) % self.PAGE_SIZE
                or len(self.raw) // self.PAGE_SIZE > min(262144, 1 << (8 * row_cycles))):
            raise ValueError("Require complete 512+16-byte pages within declared row cycles and 128 MiB")
        self.row_cycles = row_cycles
        if len(self.identifier) != 2 or not isinstance(busy_polls, int) or busy_polls < 0:
            raise ValueError("Require an explicit two-byte ID and nonnegative poll latency")
        self.pages = len(self.raw) // self.PAGE_SIZE
        self.busy_polls = busy_polls
        self.rejected_writes = 0
        self.read_count = 0
        self.transactions = []
        self.reset()

    def reset(self):
        self.mode = "idle"
        self.pending = None
        self.addresses = []
        self.cursor = self.end = 0
        self.busy_left = 0

    @property
    def ready(self):
        return self.busy_left == 0

    def poll_ready(self):
        # Abstract, deterministic latency in status-register observations, not us.
        ready = self.ready
        if self.busy_left:
            self.busy_left -= 1
        return ready

    def command(self, value):
        if value not in self.SAFE_COMMANDS:
            self.rejected_writes += 1
            raise ReadOnlyViolation(f"NAND command {value:#04x} is unsupported by the read-only model")
        if not self.ready and value not in (0x70, 0xFF):
            raise DeviceError("NAND command while busy")
        self.transactions.append({"command": hex(value), "address": []})
        self.pending = value
        self.addresses = []
        if value == 0xFF:
            self.reset()
            self.busy_left = self.busy_polls
        elif value == 0x70:
            self.mode = "status"
        else:
            self.mode = "address"

    def address(self, value):
        if self.mode != "address" or not 0 <= value <= 255:
            raise DeviceError("Unexpected NAND address cycle")
        self.addresses.append(value)
        self.transactions[-1]["address"].append(value)
        count = 1 if self.pending == 0x90 else 1 + self.row_cycles
        if len(self.addresses) < count:
            return
        if self.pending == 0x90:
            if value != 0:
                raise DeviceError("Only read-ID address zero is modeled")
            self.mode = "id"
            self.cursor = 0
        else:
            column = self.addresses[0]
            row = int.from_bytes(bytes(self.addresses[1:]), "little")
            base = {0x00: 0, 0x01: 256, 0x50: 512}[self.pending]
            if row >= self.pages or base + column >= self.PAGE_SIZE:
                raise DeviceError(f"NAND address outside image: row={row}, column={base + column}")
            self.cursor = row * self.PAGE_SIZE + base + column
            self.end = (row + 1) * self.PAGE_SIZE
            self.mode = "read"
            self.busy_left = self.busy_polls

    def read(self):
        if self.mode == "status":
            # /WP held asserted by this read-only fixture; no program-fail result.
            return 0x40 if self.poll_ready() else 0
        if not self.ready:
            raise DeviceError("NAND data read while busy")
        if self.mode == "id":
            if self.cursor >= len(self.identifier):
                raise DeviceError("Read beyond the declared two-byte NAND ID")
            value = self.identifier[self.cursor]
        elif self.mode == "read":
            if self.cursor >= self.end:
                raise DeviceError("Read beyond selected NAND page; issue a new read/address sequence")
            value = self.raw[self.cursor]
        else:
            raise DeviceError(f"NAND data read in {self.mode} phase")
        self.cursor += 1
        self.read_count += 1
        return value

    def data_write(self, _value):
        self.rejected_writes += 1
        raise ReadOnlyViolation("NAND data programming is disabled")

    def identity(self):
        return {"raw_sha256": sha256(self.raw).hexdigest(), "raw_bytes": len(self.raw),
                "pages": self.pages, "data_bytes": 512, "spare_bytes": 16,
                "id_fixture_hex": self.identifier.hex(), "read_only": True,
                "row_cycles": self.row_cycles,
                "latency_unit": "status polls", "busy_polls": self.busy_polls}
