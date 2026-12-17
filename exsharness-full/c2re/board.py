"""Partial C-2 board for executing original NAND routines with strict MMIO."""
from unicorn import UC_PROT_READ, UC_PROT_EXEC, UC_HOOK_MEM_READ, UC_HOOK_BLOCK
from unicorn import sparc_const as r
from .firmware import LOAD_BASE
from .hardware import REGISTERS
from .nand import DeviceError
from .sparc import new_cpu, run_native_to_nop
from .wiring import BoardSignals


class BoardAccessError(DeviceError):
    pass


class C2Board:
    RAM_BASE = 0x01000000
    RAM_SIZE = 0x00800000
    BUFFER = 0x017D0000
    STACK = 0x017FF000
    SENTINEL = 0x00200000  # Dedicated host fixture, not a claimed camera region.

    def __init__(self, firmware, card, *, transaction_budget=20000):
        if not isinstance(transaction_budget, int) or not 1 <= transaction_budget <= 25000000:
            raise ValueError("MMIO transaction budget must be 1..25000000")
        if firmware.region in ("e2500", "e4500", "custom"):
            raise ValueError("C2Board requires an Olympus profile")
        self.transaction_budget = transaction_budget
        self.firmware, self.card = firmware, card
        self.cpu = new_cpu()
        self.signals = BoardSignals()
        self.trace = []
        self.substitutions = []
        self.accesses = 0
        self.fault = None
        self.pending_error = None
        self.phase = 0
        self.fixture_ready = False
        self.fixture_generation = 0
        self.display_enabled = None
        self.storage_gate = 0
        self.signal_1978 = 0  # Explicit raw register fixture; other bits unsupported.
        self.signal_19b0 = 0  # Bit 8 is dynamically supplied by NAND readiness.
        rounded = (len(firmware.payload) + 0xFFF) & ~0xFFF
        self.cpu.mem_map(LOAD_BASE, rounded)
        self.cpu.mem_write(LOAD_BASE, firmware.payload)
        self.cpu.mem_protect(LOAD_BASE, rounded, UC_PROT_READ | UC_PROT_EXEC)
        self.cpu.mem_map(self.RAM_BASE, self.RAM_SIZE)
        self.cpu.mem_map(self.SENTINEL, 0x1000)
        self.cpu.mem_write(self.SENTINEL, bytes.fromhex("01000000") * 2)
        self.cpu.mem_protect(self.SENTINEL, 0x1000, UC_PROT_EXEC)
        # Guard page-rounded firmware padding: absent bytes must not read as zero.
        tail = LOAD_BASE + len(firmware.payload)
        if tail < LOAD_BASE + rounded:
            self.cpu.hook_add(UC_HOOK_MEM_READ, self._padding,
                              begin=LOAD_BASE, end=LOAD_BASE + rounded - 1)
            self.cpu.hook_add(UC_HOOK_BLOCK, self._padding_block,
                              begin=LOAD_BASE, end=LOAD_BASE + rounded - 1)
        for base in (0xA00000, 0xA01000, 0x08000000):
            self.cpu.mmio_map(base, 0x1000, self._read, base, self._write, base)

    def _padding(self, _cpu, _access, address, size, _value, _data):
        if address + size > LOAD_BASE + len(self.firmware.payload):
            raise BoardAccessError(f"Missing update bytes at {address:#x}+{size}")

    def _padding_block(self, _cpu, address, size, _data):
        if address + size > LOAD_BASE + len(self.firmware.payload):
            raise BoardAccessError(f"Instruction block crosses missing update bytes at {address:#x}+{size}")

    def _record(self, operation, address, size, value):
        event = {"op": operation, "address": hex(address), "size": size, "value": hex(value),
                 "pc": hex(self.cpu.reg_read(r.UC_SPARC_REG_PC))}
        self.accesses += 1
        if self.accesses > self.transaction_budget:
            raise BoardAccessError("MMIO transaction budget exhausted")
        self.trace.append(event)

    def _validate(self, operation, address, size):
        if self.signals.srst or self.signals.arst or not self.fixture_ready:
            raise BoardAccessError("Storage fixture not initialized or board reset asserted")
        register = REGISTERS.get(address)
        if register is None or size != register["width"] or operation not in register["access"]:
            raise BoardAccessError(f"Unknown/unsupported MMIO {operation} {address:#x} width={size}")

    def _read(self, _cpu, offset, size, base):
        address = base + offset
        try:
            self._validate("read", address, size)
            if address == 0xA019B0:
                value = self.signal_19b0 | (int(self.card.poll_ready()) << 8)
            elif address == 0xA01978:
                value = self.signal_1978
            elif address == 0xA009B8:
                value = self.storage_gate
            elif address == 0x08000000:
                if self.phase != 0:
                    raise BoardAccessError("NAND read outside data phase")
                # This abstract phase->direction policy is a declared model,
                # not a recovered CBEN/CDIR register assignment.
                self.signals.bus.cdir = False
                if self.signals.bus.cben or self.signals.bus.owner != "cpu":
                    raise BoardAccessError("NAND read with buffer disabled or bus granted away")
                value = self.signals.bus.transfer(card=self.card.read())
            else:
                raise BoardAccessError("Register has no modeled read semantics")
            self._record("read", address, size, value)
            return value
        except Exception as exc:
            self.fault = {"op": "read", "address": hex(address), "size": size, "error": str(exc),
                          "pc": hex(self.cpu.reg_read(r.UC_SPARC_REG_PC))}
            self.pending_error = exc
            self.cpu.emu_stop()
            # ctypes requires an integer even on an aborted MMIO callback.
            # The containing run is discarded and raises before exposing state.
            return 0

    def _write(self, _cpu, offset, size, value, base):
        address = base + offset
        try:
            self._validate("write", address, size)
            self._record("write", address, size, value)
            if address == 0xA00930:
                if value not in (0, 1, 2, 4):
                    raise BoardAccessError(f"Unmodeled NAND phase selector {value:#x}")
                self.phase = value
            elif address == 0xA009B8:
                if value not in (0, 1):
                    raise BoardAccessError("Unsupported storage dispatcher gate bits")
                self.storage_gate = value
            elif address == 0xA0042C:
                if value not in (0, 1):
                    raise BoardAccessError("Unsupported display-enable value")
                self.display_enabled = bool(value)
            elif address == 0x08000000:
                if value > 255:
                    raise BoardAccessError("NAND word writes must contain one low-lane byte")
                self.signals.bus.cdir = True
                byte = self.signals.bus.transfer(host=value)
                if self.phase == 4:
                    self.card.command(byte)
                elif self.phase == 2:
                    self.card.address(byte)
                else:
                    self.card.data_write(byte)
        except Exception as exc:
            self.fault = {"op": "write", "address": hex(address), "size": size, "value": hex(value),
                          "error": str(exc), "pc": hex(self.cpu.reg_read(r.UC_SPARC_REG_PC))}
            self.pending_error = exc
            self.cpu.emu_stop()

    def initialize_storage_fixture(self):
        if self.signals.srst or self.signals.arst:
            raise BoardAccessError("Release reset before initializing the post-startup fixture")
        # Reconstruct the declared zero-filled SDRAM fixture on every initialization.
        self.cpu.mem_write(self.RAM_BASE, bytes(self.RAM_SIZE))
        self.fixture_generation += 1
        self.card.reset()
        self.display_enabled = None
        self.storage_gate = 0
        self.phase = 0
        self.signals.bus.owner = "cpu"
        self.signals.bus.cben = False
        self.fixture_ready = True
        for address, data in ((0x17F07B0, b"\x00"), (0x17F07B9, b"\x40"),
                              (0x17F07AA, b"\x04"), (0x17F07A7, b"\x01"),
                              (0x17F07A0, b"\x00"), (0x17F07A8, b"\x10")):
            self.cpu.mem_write(address, data)

    def main_reset(self, asserted):
        self.signals.main_reset(asserted)
        if asserted:
            self.fixture_ready = False

    def asic_reset(self, asserted):
        self.signals.asic_reset(asserted)
        if asserted:
            self.fixture_ready = False
            self.phase = 0
            self.display_enabled = None

    def call(self, entry, *args, timeout_us=250000):
        self._check_execution()
        if len(args) > 6:
            raise ValueError("At most six SPARC register arguments")
        self.firmware.offset(entry, 4)
        self.cpu.reg_write(r.UC_SPARC_REG_SP, self.STACK)
        self.cpu.reg_write(r.UC_SPARC_REG_O7, self.SENTINEL - 8)
        for i, value in enumerate(args):
            self.cpu.reg_write(getattr(r, f"UC_SPARC_REG_O{i}"), value)
        # Every stock instruction, call, return and timer helper executes natively.
        # No instruction counting/hook, jmpl split or substituted NAND callee.
        self.run_native(entry, timeout_us=timeout_us)
        return self.cpu.reg_read(r.UC_SPARC_REG_O0)

    def run_native(self, entry, *, timeout_us=250000):
        self._check_execution()
        try:
            return run_native_to_nop(self.cpu, entry, self.SENTINEL, timeout_us=timeout_us)
        except Exception as exc:
            if self.fault is None:
                self.fault = {"op": "execution", "error": str(exc),
                              "pc": hex(self.cpu.reg_read(r.UC_SPARC_REG_PC))}
            raise
        finally:
            if self.pending_error is not None:
                raise self.pending_error

    def run_blocks(self, runner, entry, *, timeout_us=250000):
        self._check_execution()
        try:
            return runner.run(entry, timeout_us=timeout_us)
        except Exception as exc:
            if self.fault is None:
                self.fault = {"op": "execution", "error": str(exc),
                              "pc": hex(self.cpu.reg_read(r.UC_SPARC_REG_PC))}
            raise
        finally:
            if self.pending_error is not None:
                raise self.pending_error

    def _check_execution(self):
        if self.fault is not None:
            raise BoardAccessError("Discard board after an execution/device fault; create a fresh fixture")
        if not self.fixture_ready or self.signals.srst or self.signals.arst:
            raise BoardAccessError("Cannot execute without an initialized, released fixture")

    def summary(self):
        return {"card": self.card.identity(), "mmio_transactions": self.accesses,
                "display_enabled_fixture": self.display_enabled,
                "nand_bytes_read": self.card.read_count, "commands": self.card.transactions,
                "fault": self.fault, "substitutions": self.substitutions,
                "execution": "native to NOP sentinel or declared block boundary; no instruction hooks/counting",
                "interrupts": self.signals.interrupt_wiring(),
                "ram": {"base": hex(self.RAM_BASE), "bytes": self.RAM_SIZE,
                        "confidence": "8 MiB ASIC SDRAM capacity confirmed; CPU aperture inferred"}}
