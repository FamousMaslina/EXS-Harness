"""Nikon CF IDENTIFY and sector reads against an immutable logical disk.

The guest issues commands and polls readiness. The device supplies one busy
poll, synthetic IDENTIFY words and immediate 512-byte DMA completion. No
writes to the medium, replay of power-on, or claims about physical timing.
"""
from dataclasses import dataclass
from hashlib import sha256
from unicorn import sparc_const as r

from .experiment import machine
from .firmware import PROFILES
from .sparc import NativeBlocks, Boundaries

CF = 0x08000000
ASIC = 0xA00000
BUFFER = 0x04010000
SECTOR = 512


@dataclass(frozen=True)
class Driver:
    identify: int
    read: int
    wait: int
    timing: int
    cache: int
    slow: int
    normal: int
    state: int
    stack: int
    features: int
    mask: int


DRIVERS = {
    "e2500": Driver(0x21E8C, 0x210D4, 0x21D5C, 0x2C840, 0x11EF4, 14, 0xB3B,
                    0x047EA9E4, 0x047FCF50, 0x20E98, 0x13ABC),
    "e4500": Driver(0x25F5C, 0x25180, 0x25E2C, 0x30700, 0x11EB0, 19, 0xF00,
                    0x04FEA9F8, 0x04FFD190, 0x24F94, 0x13B30),
}


class CompactFlash:
    """Strict register paths observed in the pinned camera drivers."""
    STUCK_POLLS = 32  # Host fault-injection limit, independent of the guest clock.

    def __init__(self, disk):
        if not isinstance(disk, bytes) or len(disk) % SECTOR or not 1 <= len(disk)//SECTOR <= 1 << 24:
            raise ValueError("Require immutable 512-byte logical sectors, within the 24-bit read fixture")
        self.disk = disk
        self.sectors = len(disk)//SECTOR
        self.identity = bytearray(SECTOR)
        self.identity[0:2] = b"\x8a\x84"
        self.identity[120:124] = self.sectors.to_bytes(4, "little")
        self.reset()

    def reset(self):
        self.phase = "idle"
        self.count = self.lba = self.words = self.done = self.polls = 0
        self.fail = self.busy = self.stuck_busy = False
        self.mask = 0xA55A00F0
        self.log = []

    def read(self, address, size):
        if (address, size) == (ASIC+0xE04, 4):
            return 2
        if (address, size) == (ASIC+0x42C, 4):
            return self.mask
        if (address, size) == (CF+0x1E, 2):
            if self.busy:
                if self.stuck_busy:
                    if self.polls >= self.STUCK_POLLS:
                        raise RuntimeError("Synthetic CF busy poll limit reached. Discard the board")
                    self.polls += 1
                    return 0x80
                self.busy = False
                self.polls += 1
                return 0x80
            if self.fail and self.phase == "identify":
                return 0x51
            if self.phase in ("identify", "destination"):
                return 0x58
            if self.phase == "idle":
                return 0x50
        if (address, size) == (CF+2, 2) and self.phase == "identify" and not self.busy and not self.fail:
            offset = 2*self.words
            self.words += 1
            if self.words == 256:
                self.phase = "idle"
            return int.from_bytes(self.identity[offset:offset+2], "little")
        if (address, size) == (ASIC+0xE2C, 4) and self.phase == "complete":
            self.phase = "ack"
            return 0x10000
        raise ValueError(f"Unknown CF read {address:#x}/{size} in {self.phase}")

    def write(self, cpu, address, size, value):
        if size != 4:
            raise ValueError(f"Unsupported CF write width {size}")
        key = self.phase, address
        if key == ("idle", ASIC+0x42C):
            self.mask = value
        elif key == ("idle", CF+0x30) and value == 0xAA:
            self.phase = "feature"
        elif key == ("feature", CF+8) and value == 0:
            self.phase = "set"
        elif key == ("set", CF+0x1C) and value == 0xEF:
            self.phase = "idle"
        elif key == ("idle", CF+0x1C) and value == 0xEC:
            self.phase, self.busy = "identify", True
        elif key == ("idle", CF+8) and 0x100 <= value <= 0xffff:
            self.count, self.lba = value >> 8, value & 255
            self.phase = "address"
        elif key == ("address", CF+0x10) and value <= 0xffff:
            self.lba |= (value & 0xFF00) | ((value & 255) << 16)
            if self.lba + self.count > self.sectors:
                raise ValueError("Guest CF request exceeds disk")
            self.phase = "command"
        elif key == ("command", CF+0x1C) and value == 0xE020:
            self.phase, self.busy = "configure", True
        elif key == ("configure", ASIC+0xE20) and value == 0:
            self.phase = "size"
        elif key == ("size", ASIC+0xE28) and value == 0x400200:
            self.phase = "destination"
        elif (key == ("destination", ASIC+0xE24) and not self.busy
              and value == BUFFER + self.done*SECTOR):
            self.phase = "start"
        elif key == ("start", ASIC+0xE2C) and value == 0x1103:
            start = (self.lba+self.done)*SECTOR
            cpu.mem_write(BUFFER+self.done*SECTOR, self.disk[start:start+SECTOR])
            self.phase = "complete"
        elif key == ("ack", ASIC+0xE2C) and value == 0:
            self.done += 1
            self.busy = self.done < self.count
            self.phase = "destination" if self.busy else "idle"
        else:
            raise ValueError(f"Unknown CF write {address:#x}/{size}={value:#x} in {self.phase}")


class NikonBoard:
    """Reusable initialized memory fixture. Abort permanently on device/CPU faults."""
    def __init__(self, fw, disk, *, external_watchdog=False):
        if fw.region not in DRIVERS or sha256(fw.package).hexdigest() != PROFILES[fw.region].digest:
            raise ValueError("A pinned Nikon package is required")
        if fw.payload != fw.package[96:] or fw.base != 0x10000:
            raise ValueError("Nikon application mapping mismatch")
        self.driver = d = DRIVERS[fw.region]
        self.external_watchdog = external_watchdog
        self.device = CompactFlash(disk)
        self.cpu, self.end = machine(fw, [(d.state & -4096, 4096), ((d.stack-4096) & -4096, 8192),
                                          (BUFFER-4096, 0x22000)])
        self.cpu.mem_write(d.state, bytes(4))
        self.fault = None
        self.reads = 0
        self.transfers = 0
        self.cache = {}
        for page in (ASIC, CF):
            self.cpu.mmio_map(page, 4096, self._read, page, self._write, page)
        self.cpu.reg_write(r.UC_SPARC_REG_SP, d.stack)
        self.context = self.cpu.context_save()

    def _access(self, cpu, addr, size, value=None):
        dev = self.device
        try:
            if len(dev.log) >= 8192:
                raise ValueError("CF transaction budget exceeded")
            op = "read" if value is None else "write"
            if value is None:
                value = dev.read(addr, size)
            else:
                dev.write(cpu, addr, size, value)
            dev.log.append((hex(cpu.reg_read(r.UC_SPARC_REG_PC)), op, hex(addr), size, hex(value)))
            return value
        except Exception as exc:
            self.fault = exc
            cpu.emu_stop()
            return 0  # ctypes callback result is discarded with the faulted board.

    def _read(self, cpu, offset, size, base):
        return self._access(cpu, base+offset, size)

    def _write(self, cpu, offset, size, value, base):
        self._access(cpu, base+offset, size, value)

    def _begin(self):
        if self.fault is not None:
            raise RuntimeError("Discard the faulted Nikon board")
        self.cpu.context_restore(self.context)
        self.device.reset()
        self.cpu.mem_write(self.driver.state, bytes(4))
        self.cpu.mem_write((self.driver.stack-4096) & -4096, bytes(8192))

    def control(self, kind):
        """Isolated original set-feature stores or masked register update."""
        self._begin()
        cpu, d = self.cpu, self.driver
        if kind == "features":
            entry, size = d.features, 32
        elif kind == "mask":
            entry, size = d.mask, 40
            cpu.reg_write(r.UC_SPARC_REG_FP, d.stack)
            cpu.mem_write(d.stack-32, (0xff).to_bytes(4, "big"))
            cpu.reg_write(r.UC_SPARC_REG_G4, 0x17)
        else:
            raise ValueError("Unknown board control")
        runner = Boundaries(cpu, [entry+size])
        try:
            runner.run(entry, count=20, timeout_us=500000)
            if kind == "mask" and self.device.mask != 0xA55A0017:
                raise RuntimeError("Masked register update mismatch")
            if self.device.phase != "idle" or len(self.device.log) != (3 if kind == "features" else 2):
                raise RuntimeError("MMIO control incomplete")
            return {"entry": hex(entry), "stop": hex(entry+size), "mmio": self.device.log}
        except Exception as exc:
            self.fault = self.fault or exc
            raise self.fault
        finally:
            runner.close()

    def request(self, lba=None, count=1, *, error=False, stuck_busy=False):
        """Inject either an IDENTIFY error or persistent busy with a bounded host abort."""
        if type(stuck_busy) is not bool or (stuck_busy and error):
            raise ValueError("Choose one CompactFlash fault at a time")
        if lba is not None and (not 0 <= lba < self.device.sectors or not 1 <= count <= 255
                                or lba+count > self.device.sectors or error):
            raise ValueError("Bad CF sector, count or fault selector")
        self._begin()
        cpu, d, dev = self.cpu, self.driver, self.device
        dev.fail = error
        dev.stuck_busy = stuck_busy
        identify = lba is None
        entry = d.identify if identify else d.read
        args = (BUFFER,) if identify else (lba, BUFFER, count)
        size = SECTOR if identify else count*SECTOR
        guard = b"\xa5"*16
        cpu.mem_write(BUFFER-16, guard + b"\x6d"*size + guard)
        for reg, value in zip((r.UC_SPARC_REG_O0, r.UC_SPARC_REG_O1, r.UC_SPARC_REG_O2), args):
            cpu.reg_write(reg, value)
        runner = NativeBlocks(cpu, [d.timing, d.cache], self.end)
        services = []
        pc = entry
        try:
            for _ in range(count+8):
                # The CLI owns a process-tree watchdog. Avoid creating a Windows
                # timer thread per helper for every sector of a fragmented file.
                hit = runner.run(pc, timeout_us=0 if self.external_watchdog else 500000,
                                 external_watchdog=self.external_watchdog)
                if self.fault:
                    raise self.fault
                if hit == self.end:
                    break
                caller = cpu.reg_read(r.UC_SPARC_REG_O7)
                arg = cpu.reg_read(r.UC_SPARC_REG_O0)
                if hit == d.timing and ((caller, arg) in ((d.wait+8, d.slow),
                        (d.identify+0x108, d.normal), (d.read+0x16C, d.normal))):
                    services.append(("timing", hex(caller), hex(arg)))
                elif hit == d.cache and caller == d.read+0x160 and not identify:
                    services.append(("ASI cache", hex(caller)))
                else:
                    raise RuntimeError(f"Unexpected service {hit:#x} from {caller:#x}, arg {arg:#x}")
                pc = caller+8  # Host no-op at the entire named helper. Return value unused.
            else:
                raise RuntimeError("CF service resumption limit")
            status = cpu.reg_read(r.UC_SPARC_REG_O0)
            if cpu.reg_read(r.UC_SPARC_REG_SP) != d.stack or status != (8 if error else 0):
                raise RuntimeError(f"CF stack/return mismatch, status={status}")
            if identify:
                if dev.words != (0 if error else 256) or len(services) != (2 if error else 4) or dev.polls != 1:
                    raise RuntimeError("IDENTIFY transaction mismatch")
                expected = b"\x6d"*512 if error else bytes(dev.identity)
            else:
                if ((dev.lba, dev.count, dev.done, dev.polls) != (lba, count, count, count)
                        or len(services) != count+3 or services[-2][0] != "ASI cache"):
                    raise RuntimeError("CF register sequence mismatch")
                expected = dev.disk[lba*512:(lba+count)*512]
            expected_phase = "identify" if error else "idle"
            if dev.phase != expected_phase or bytes(cpu.mem_read(BUFFER-16, size+32)) != guard+expected+guard:
                raise RuntimeError("CF data, canary or phase mismatch")
            self.transfers += len(dev.log)
            self.reads += 0 if identify else count
            return {"entry": hex(entry), "return": status, "lba": lba, "bytes": 0 if error else size,
                    "substitutions": services, "mmio": dev.log, "buffer_sha256": sha256(expected).hexdigest()}
        except Exception as exc:
            self.fault = self.fault or exc
            raise self.fault
        finally:
            runner.close()

    def read_sector(self, lba):
        if self.fault is not None:
            raise RuntimeError("Discard the faulted Nikon board")
        if lba not in self.cache:
            if len(self.cache) >= 65536:
                raise ValueError("Sector cache budget exceeded")
            self.request(lba)
            self.cache[lba] = bytes(self.cpu.mem_read(BUFFER, SECTOR))
        return self.cache[lba]
