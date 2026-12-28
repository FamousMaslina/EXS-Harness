"""Olympus C-720 Ultra Zoom. Original service package and ST20-C1 fixtures."""
from hashlib import sha256
import struct
import zipfile

from .firmware import ROOT
from .st20 import Bus, CPU, RETURN

HOME = ROOT / "c720uz/OLYMPUS_C-720_UZ/C-720 UZ"
PACKAGE = HOME / "Firmware/Firmware C-720UZ 1036_1001.zip"
BOOT = 0x40000000
USER = 0x40020000
DATA = 0x40800000
SRAM = 0x80000000
SDRAM = 0xc0000000
RAM = ((SRAM, 8192), (SDRAM, 0x400000))
STACK = SDRAM + 0x1ff000
PIN = {
    "S0031001.bin": (0x20000, "84bc51db3ca7d0488adeb990962e00b8c00efab35be16d1e90d86a16915cb453"),
    "E0031036.bin": (0x1b0000, "242f99496de1ebad658f5a84b9bec4f725b3b9aa53ccb0d6366ec238315f0964"),
}
LANES = (1, 3, 0, 2, 6, 4, 7, 5, 11, 10, 9, 8, 13, 14, 12, 15)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def profile():
    return dict(camera="Olympus C-720 Ultra Zoom", cpu="ST20-C1", byte_order="little",
                filename=PACKAGE.relative_to(ROOT).as_posix(), present=PACKAGE.is_file(),
                files={k: v[1] for k, v in PIN.items()})


def member(path, name, size, expected):
    with zipfile.ZipFile(path) as z:
        entries = [i for i in z.infolist() if i.filename == name]
        check(len(entries) == 1 and entries[0].file_size == size, f"Missing, duplicate or wrong size {name}")
        raw = z.read(entries[0])
    check(digest(raw) == expected, f"Wrong identity for {name}")
    return raw


def unpack(raw):
    """S0031001 0x40008ca4. First and last 16 bytes stay in original order."""
    check(len(raw) > 32 and not len(raw) % 16, "Invalid lane span")
    out = bytearray(raw)
    for i, j in enumerate(LANES):
        out[16+i:-16:16] = raw[16+j:-16:16].translate(INVERT)
    return bytes(out)


INVERT = bytes(reversed(range(256)))


def word_sum(data):
    return sum(word for word, in struct.iter_unpack("<I", data)) & 0xffffffff


class Images:
    def __init__(self, path=PACKAGE):
        self.boot, self.raw = (member(path, "dcolymp/"+k, *pin) for k, pin in PIN.items())
        self.rom = ((BOOT, self.boot), (USER, unpack(self.raw[:0xe0000])),
                    (DATA, unpack(self.raw[0xe0000:])))
        for base, block in self.rom:
            check(not word_sum(block), f"32-bit sum at {base:#x}")
            check(struct.unpack_from("<I", block, len(block)-12)[0] & ~1 == base, "Bad footer")
            if base != BOOT:
                check(block[:8] == block[-8:] == b"E0036\x10\0\0", "Bad E003 version")
                end, start = struct.unpack_from("<II", block, 8)
                check(end-start+16 == len(block), "Bad section length")
        check(self.boot[-8:] == b"BOOT\x01\x10\0\0", "Bad S003 version")

    def identity(self):
        return dict(profile(), segments=[dict(base=hex(p), size=len(b), sha256=digest(b),
                                              sum32=0) for p, b in self.rom])

    def bus(self, device=None, ram=RAM):
        return Bus(self.rom, ram, device)

    def bus_with_code(self, device=None):
        # Only the boot scatter record at 0x4001356c is mapped executable.
        size, src, dst = struct.unpack_from("<III", self.boot, 0x1356c)
        check((size, src, dst) == (0x5b0, 0x40012fa4, 0x800017a4), "Wrong SRAM text")
        code = self.boot[src-BOOT:src-BOOT+size]
        return Bus((*self.rom, (dst, code)), ((SRAM, dst-SRAM), RAM[1]), device)


def call(bus, pc, args=(), *, stack=STACK, stop=RETURN, limit=5000000, seconds=15):
    check(0 <= pc <= 0xffffffff and 0 <= stop <= 0xffffffff and
          0 <= stack < RETURN and stack % 4 == 0 and len(args) <= 16, "Invalid C1 call")
    bus.span(stack, max(3, len(args)+1)*4, "write")
    bus.access(0, stack, 4, RETURN)
    for i, value in enumerate(args[2:], 3):
        bus.access(0, stack+4*i, 4, value)
    cpu = CPU(bus, pc, stack, *args[:2])
    cpu.run(stop, limit, seconds)
    if stop == RETURN:
        check(cpu.w == stack, "C1 workspace unbalanced")
    return cpu


def scatter(images, ptr):
    bus = images.bus()
    table = bus.access(0, ptr+4)
    expected = []
    for i in range(64):
        size, src, dst = struct.unpack("<III", bus.read(table+12*i, 12))
        if not size:
            break
        check(size <= 0x80000, "Oversize scatter record")
        bus.put(dst, b"\xa5"*size)
        expected.append((dst, bytes(size) if src == SRAM else bus.read(src, size)))
    check(len(expected) == (20 if ptr == BOOT+12 else 30), "Unexpected scatter table")
    cpu = call(bus, BOOT+0x127bc, [ptr])
    for dst, data in expected:
        check(bus.read(dst, len(data)) == data, f"Scatter mismatch at {dst:#x}")
    return dict(table=hex(table), records=len(expected), bytes=sum(len(x) for _, x in expected),
                execution=cpu.state())


def routines(images):
    # Exercise exact header splitting, a malformed continuation and body transformation.
    buf, dest = SDRAM+0x200000, SDRAM+0x2000
    bus = images.bus()
    bus.put(buf, images.raw)
    c = call(bus, BOOT+0x969c, [SDRAM, dest, buf])
    for offset, target, size in [(0, USER, 0xe0000), (0xe0000, DATA, 0xd0000)]:
        check(struct.unpack("<III", bus.read(dest+16*bool(offset), 12)) == (buf+offset, target, size),
              "Section splitter disagrees with host")
    check(c.a == 0 and bus.access(0, dest+40) == 0, "Missing section terminator")
    bus.access(0, buf+0xe000c, 4, DATA+1)
    check(call(bus, BOOT+0x969c, [SDRAM, dest, buf]).a == 0x3321, "Extra section accepted")
    for raw in (images.raw[:4096], images.raw[0xe0000:0xe1000]):
        bus.put(buf, raw)
        c = call(bus, BOOT+0x8ca4, [SDRAM, buf, len(raw)])
        check(c.a == 0 and bus.read(buf, len(raw)) == unpack(raw), "Lane transform mismatch")
    check(call(bus, BOOT+0x8ca4, [SDRAM, buf, 33]).a == 0x3200, "Bad length accepted")
    return dict(splitter="0x4000969c", transform="0x40008ca4", checked_samples=2,
                rejection=["continuation", "unaligned size"],
                scatter=[scatter(images, ptr) for ptr in (BOOT+12, USER+44)])
