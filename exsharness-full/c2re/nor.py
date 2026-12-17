"""In-memory x16 NOR command profile for the recovered application updater.

I-12 draws MBM29LV800TE, 1 MiB, top boot. Only the stock application's
unlock/program/sector-erase sequences are supported. Latency is a fixture;
this is not a full flash-silicon, chip-select, or power-loss implementation.
"""
from hashlib import sha256
from .nand import DeviceError


class ApplicationNor:
    SIZE = 0x100000
    START = 0x10000
    END = 0xF8000
    MARKER = 0xFC000
    UNLOCK1, UNLOCK2 = 0x4AAAA, 0x45554

    def __init__(self, image, *, busy_polls=2, stuck_busy=False):
        if len(image) != self.SIZE or not isinstance(busy_polls, int) or busy_polls < 0:
            raise ValueError("Exactly 1 MiB NOR and nonnegative readiness latency required")
        self.original = bytes(image)
        self.data = bytearray(image)
        self.state = "read"
        self.busy_polls = busy_polls
        self.remaining = 0
        self.stuck_busy = stuck_busy
        self.pending_sectors = []
        self.erased = []
        self.programmed = 0
        self.reads = self.writes = 0
        self.resets = 0
        self.program_digest = sha256()

    def _range(self, address, size):
        if size not in (1, 2, 4) or address % size or not 0 <= address <= self.SIZE - size:
            raise DeviceError(f"Unsupported NOR access {address:#x}+{size}")

    def read(self, address, size):
        self._range(address, size)
        self.reads += 1
        if self.state in ("erase_window", "erase_busy"):
            if size != 2 or not any(start <= address < min(start + 0x10000, self.END)
                                    for start in self.pending_sectors):
                raise DeviceError("Erase-status poll requires a halfword within a selected sector")
            self.state = "erase_busy"
            if self.stuck_busy or self.remaining:
                self.remaining = max(0, self.remaining - 1)
                return 0  # Fixture: no DQ7 or DQ5 completion indication.
            for start in self.pending_sectors:
                end = min(start + 0x10000, self.END)
                self.data[start:end] = b"\xff" * (end - start)
                self.erased.append(start)
            self.pending_sectors.clear()
            self.state = "read"
        elif self.state != "read":
            raise DeviceError("NOR array read during an incomplete command")
        return int.from_bytes(self.data[address:address + size], "big")

    def write(self, address, size, value):
        self._range(address, size)
        if size != 2 or not 0 <= value <= 0xFFFF:
            raise DeviceError("NOR commands/program data require an aligned x16 access")
        self.writes += 1
        if self.state == "program":
            if not (self.START <= address < self.END or address == self.MARKER):
                raise DeviceError("Application NOR profile forbids boot/calibration/settings writes")
            old = int.from_bytes(self.data[address:address + 2], "big")
            if old & value != value:
                raise DeviceError("NOR programming cannot change zero bits to one")
            self.data[address:address + 2] = value.to_bytes(2, "big")
            self.programmed += 1
            self.program_digest.update(address.to_bytes(4, "big") + value.to_bytes(2, "big"))
            self.state = "read"
        elif value == 0xF0 and self.state != "erase_busy":
            self.pending_sectors.clear()
            self.remaining = 0
            self.state = "read"
            self.resets += 1
        elif self.state == "read" and (address, value) == (self.UNLOCK1, 0xAA):
            self.state = "unlock1"
        elif self.state == "unlock1" and (address, value) == (self.UNLOCK2, 0x55):
            self.state = "unlock2"
        elif self.state == "unlock2" and address == self.UNLOCK1 and value in (0x80, 0xA0):
            self.state = "erase1" if value == 0x80 else "program"
        elif self.state == "erase1" and (address, value) == (self.UNLOCK1, 0xAA):
            self.state = "erase2"
        elif self.state == "erase2" and (address, value) == (self.UNLOCK2, 0x55):
            self.state = "erase_select"
        elif self.state in ("erase_select", "erase_window") and value == 0x30:
            if address % 0x10000 or not self.START <= address <= 0xF0000:
                raise DeviceError("Unsupported erase sector; boot and persistent sectors are protected")
            if address not in self.pending_sectors:
                self.pending_sectors.append(address)
            self.remaining = self.busy_polls
            self.state = "erase_window"
        else:
            raise DeviceError(f"Unknown NOR command {address:#x}={value:#x} in {self.state}")

    def summary(self):
        return {"input_sha256": sha256(self.original).hexdigest(),
                "result_sha256": sha256(self.data).hexdigest(), "bytes": self.SIZE,
                "erase_addresses": [hex(a) for a in self.erased],
                "halfwords_programmed": self.programmed,
                "program_transactions_sha256": self.program_digest.hexdigest(),
                "reads": self.reads, "writes": self.writes, "reset_commands": self.resets,
                "latency": "immediate program; first erase poll closes selection, then bounded poll latency",
                "state": self.state, "host_input_mutated": False}
