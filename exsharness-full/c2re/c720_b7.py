"""Private revised B7 USER fragments. Synthetic clock, application state and replies."""
import struct
import zlib

from . import c720 as cam, st20
from .c720_1030 import Installed
from .firmware import ROOT

IMAGE = ROOT / "fw/c720uz/b7/E0031030.bin"
DIGEST = "8b43190dc05bd17f6ef1091d0895527531a7dd9041666a9ea4532d92331b1bfe"
G, STATE, MEMORY, LINK = 0xC00C3000, 0xC01222A8, 0xC0122328, 0xC0122594
DIAL, CONTACT, CLOCK = 0xC00C558C, 0xC00C5574, 0x20000464


def _word(v):
    if type(v) is not int or not 0 <= v <= 0xFFFFFFFF:
        raise ValueError("Expected an unsigned 32-bit word")
    return v


class _Clock:
    def __init__(self, ticks):
        self.ticks = _word(ticks)

    def handles(self, address):
        return address == CLOCK

    def transfer(self, pc, address, width, value):
        if width != 4 or value is not None:
            raise ValueError("Only a word read of the synthetic timer is supported")
        return self.ticks


def preferences(sectors):
    """Host interpretation of the two CRC-covered C7P1 sectors, in slot order."""
    if len(sectors) != 2:
        raise ValueError("Supply both slot positions, using None for missing sectors")
    valid = []
    for index, data in enumerate(sectors):
        if data is None or len(data) != 512:
            continue
        magic, slot, gen, swap, keys, options = struct.unpack_from("<4s5I", data)
        if magic != b"C7P1" or slot != index or swap > 1:
            continue
        if keys and (keys & ~0xFFF != 0x4B330000 or any((keys >> n) & 15 > 4 for n in (0, 4, 8))):
            continue
        if options and (options & ~511 != 0x21420000 or options & 15 > 13):
            continue
        if zlib.crc32(data[:508]) == int.from_bytes(data[508:], "little"):
            valid.append((gen, data))
    if not valid:
        return dict(exif=True, pc=False)
    gen, data = max(valid, key=lambda pair: pair[0])
    link, link_gen, tag, tag_gen = struct.unpack_from("<4sI4sI", data, 40)
    return dict(exif=not (gen and tag_gen == gen and tag == bytes(4)),
                pc=len(valid) == 2 and link == b"LNK5" and link_gen == gen)


class Bench:
    """Fresh RAM per trial. Runs only named entries of the exact offline application."""

    def __init__(self):
        stock = Installed()
        raw = IMAGE.read_bytes()
        if cam.digest(raw) != DIGEST or cam.unpack(raw[0xE0000:]) != stock.rom[2][1]:
            raise ValueError("Expected the revised B7 application with stock data")
        self.rom = (stock.rom[0], (cam.USER, cam.unpack(raw[:0xE0000])), stock.rom[2])

    def _session(self, now=0, extra=()):
        bus = st20.Bus(self.rom, cam.RAM + extra, _Clock(now))
        for address, value in ((LINK, 1), (LINK + 60, 2), (DIAL, 2), (CONTACT, 0xFFFFFFFF),
                               (0xC00C8E78, 1), (STATE + 24, 1)):
            bus.access(0, address, 4, value)
        return bus

    def turn(self, first, second, *, now=0, queued=0, caller=0x40043661):
        """Poll after a modeled RTOS drain. Retain the original native ring order."""
        bus = self._session(now)
        bus.access(0, LINK + 4, 4, 0x103)
        bus.access(0, LINK + 20, 4, _word(queued))
        before = {}
        for offset, base, events in ((57, 0xC01CA800, first), (61, 0xC01CA900, second)):
            if len(events) > 16:
                raise ValueError("Synthetic event ring holds at most 16 pairs")
            header = G + offset * 4
            head = base + 15 * 8
            tail = base + (15 + len(events)) % 16 * 8
            bus.put(header, struct.pack("<IIIHH", head, tail, base, 16, len(events)))
            for i, event in enumerate(events):
                bus.put(base + (15 + i) % 16 * 8, struct.pack("<II", _word(event), 0))
            before[header] = bus.read(header, 16)
            before[base] = bus.read(base, 128)
        event = cam.call(bus, 0x400BC296, [_word(caller), 0], limit=20000, seconds=1).a
        assert all(bus.read(p, len(data)) == data for p, data in before.items())
        return dict(event=event, pending=bool(bus.access(0, LINK + 4)),
                    reason=bus.access(0, LINK + 100),
                    after_drain=bool(bus.access(0, LINK + 76) & 256))

    def focus(self, status, result, worker, *, cancel=False, fault=False, ready=7):
        """Supply AF outcomes and readiness to af_ready then the native release poll."""
        bus = self._session()
        for address, value in ((LINK + 48, 1), (LINK + 56, 1), (LINK + 80, 1),
                               (LINK + 84, 1), (0xC0121B9C, result), (0xC00C73EC, worker),
                               (G + 1408 * 4, ready), (0xC00E2BF0, int(cancel)),
                               (MEMORY + 196, int(fault))):
            bus.access(0, address, 4, _word(value))
        cam.call(bus, 0x400B5CE6, [_word(status)], limit=20000, seconds=1)
        event = cam.call(bus, 0x400BBAB0, [0x4004CC26, 0], limit=20000, seconds=1).a
        return dict(event=event, focus=bus.access(0, LINK + 80), stage=bus.access(0, LINK + 48))

    def preview(self, selector, rows, image):
        """Dispatch pc_frame after a simulated successful preview completion."""
        if type(selector) is not int or selector not in (0x401, 0x402, 0xC05):
            raise ValueError("Unreviewed preview selector")
        if type(rows) is not int or rows not in (420, 504) or len(image) != 640 * rows:
            raise ValueError("Expected one 640-column preview")
        source = 0xC0EB1500 if selector == 0x401 else 0xC0F4ED00
        bus = self._session(100000, ((source, len(image)),))
        bus.put(source, image)
        bus.access(0, LINK + 24, 4, 1)
        bus.put(0xC00C8E90, struct.pack("<HH", 640, rows))
        bus.access(0, 0xC00C8EA6, 2, selector)
        cam.call(bus, 0x400BA42F, [selector], limit=2000000, seconds=10)
        assert bus.read(source, len(image)) == image
        tick = bus.access(0, LINK + 32)
        pixels = None
        if tick:
            packed = bus.read(0xC0123580, 2688)
            pixels = bytes(((v >> shift) & 3) * 85 for v in packed for shift in (0, 2, 4, 6))
        return dict(pixels=pixels, sequence=bus.access(0, LINK + 28), tick=tick)

    def menu(self, row, op, *, table=0x40841F00, dial=2, expected_dial=2):
        """Run the dialog poll with a synthetic page and zero-valued properties."""
        if not 0 <= _word(row) < 80 or not 0 < _word(op) < 256:
            raise ValueError("Expected a native menu row and one operation byte")
        bus = self._session()
        page = 0xC01CA800
        for address, value in ((G + 1167 * 4, page), (page, table), (DIAL, dial),
                               (LINK + 4, 0x100 | op), (LINK + 60, expected_dial),
                               (LINK + 72, 1), (LINK + 76, 128 + row)):
            bus.access(0, address, 4, _word(value))
        bus.access(0, page + 12, 2, row)

        def property_or_idle(cpu):
            if cpu.pc == 0x400252B0:
                assert cpu.a == G and cpu.b in (10, 13, 14)
                cpu.a = 0
            else:
                cpu.a = 1
            cpu.pc = bus.access(0, cpu.w)
            return True

        bus.access(0, cam.STACK, 4, st20.RETURN)
        cpu = st20.CPU(bus, 0x400BBAB0, cam.STACK, 0x400381CE, page)
        cpu.run(st20.RETURN, 20000, 1, {0x400252B0: property_or_idle, 0x400B0D1E: property_or_idle})
        assert cpu.w == cam.STACK
        return cpu.a
