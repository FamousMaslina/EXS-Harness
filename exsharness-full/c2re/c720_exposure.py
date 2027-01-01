"""Native USER 1.030 exposure fragments. No image, clock or analog model."""

import re
import struct
from . import c720 as cam, st20
from .c720_1030 import Installed

G, BASE = 0xC00C3000, 0xC0010000
TAGS = (
    0x63CA,
    0x63D2,
    0x63E2,
    0x63F2,
    0x64F2,
    0x6502,
    0x640A,
    0x6412,
    0x6422,
    0x6432,
    0x6442,
    0x6452,
    0x6462,
    0x6472,
)


def word(index):
    return G + 4 * index


class _Session:
    params = 6172
    scatter = 0x400A95D4
    allocate = 0x400A0328
    divide = 0x400A4CFC
    sync = (0x400A5150, 0x400A5164)

    def __init__(self, img, defaults):
        self.bus = img.bus()
        self.divisions = []
        self.heap = 0xC0020000
        self.setup()
        for tag, ptr in defaults.items():
            n = self.bus.access(0, ptr - 2, 2)
            self.bus.put(word(self.params + 2 * (tag >> 4)), struct.pack("<HHI", tag, n, ptr))
        assert self.call(0xA050C) == 0
        for i, tag in enumerate(TAGS):
            assert self.bus.access(0, word(0x171F4 + i)) == defaults[tag]

    def call(self, offset, *args):
        return cam.call(self.bus, cam.BOOT + offset, [G, *args], limit=15000, seconds=1).a

    def service(self, cpu):
        if cpu.pc == self.divide:
            self.divisions.append((cpu.a, cpu.b))
            assert cpu.b > 0
            cpu.a //= cpu.b
        elif cpu.pc == self.allocate:
            assert cpu.a == G and 0 < cpu.b <= 128 and cpu.b % 4 == 0
            cpu.a = self.heap
            self.heap += cpu.b
            assert self.heap < 0xC0030000
        else:
            assert cpu.pc in self.sync
            cpu.a = 0
        cpu.pc = self.bus.access(0, cpu.w)
        return True

    def segment(self, entry, arg=0, end=st20.RETURN):
        self.bus.access(0, cam.STACK, 4, st20.RETURN)
        cpu = st20.CPU(self.bus, entry, cam.STACK, G, arg)
        hooks = {pc: self.service for pc in (self.divide, self.allocate, *self.sync)}
        cpu.run(end, limit=15000, seconds=1, hooks=hooks)
        if end == st20.RETURN:
            assert cpu.w == cam.STACK
        return cpu

    def setup(self):
        for tag, addr in [
            (0x47CA, 0x408473C4),
            (0x47AA, 0x408473B4),
            (0x47BA, 0x408473BC),
            (0x507A, 0x408479CC),
            (0x4C6A, 0x40847630),
            (0x8281, 0x4084EED0),
            (0x8641, 0x40850C18),
        ]:
            assert self.bus.access(0, addr - 4, 2) == tag
            self.bus.access(0, word(self.params + 2 * (tag >> 4) + 1), 4, addr)
        for i, tag, addr in [
            (0x171F5, 0x18A, 0x4084E840),
            (0x171F6, 0x4C6A, 0x40847630),
            (0x171F7, 0xA2A, 0x4084ED00),
            (0x17207, 0xA5A, 0x4084ED28),
            (0x17208, 0xA6A, 0x4084ED30),
        ]:
            assert self.bus.access(0, addr - 4, 2) == tag
            self.bus.access(0, word(i - 5), 4, addr)
        size, src, dst = struct.unpack("<III", self.bus.read(self.scatter, 12))
        assert size == 288 and src == 0x400A87BC and dst == 0xC0120FF8
        self.bus.put(dst, self.bus.read(src, size))


class Exposure:
    """One conversion workspace. Each full command trial starts with fresh RAM."""

    def __init__(self, image=None):
        self.image = image or Installed()
        data = self.image.rom[2][1]
        self.defaults = {0x4C6A: 0x40847630, 0xA2A: 0x4084ED00}
        for tag in (*TAGS, 0x18A, 0xA49, 0xA5A, 0xA6A):
            pattern = re.escape(struct.pack("<HH", tag, 1))
            matches = [
                m.start()
                for m in re.finditer(pattern, data)
                if m.start() % 4 == 0 and 0x47000 <= m.start() < 0x51000
            ]
            if len(matches) != 1:
                raise ValueError(f"Ambiguous default tag {tag:#x}")
            self.defaults[tag] = cam.DATA + matches[0] + 4
        self.converter = _Session(self.image, self.defaults)

    def convert(self, sv):
        if type(sv) is not int or not 939 <= sv <= 2646:
            raise ValueError("Conversion sweep requires Sv 939..2646")
        t = self.converter
        t.divisions.clear()
        return t.call(0xA169C, sv), t.call(0xA1768, sv), t.segment(0x40066BA4, sv).a

    def trial(self, sv, zoom=1, av=768, tv=1536):
        """Synthetic M exposure. Host acknowledges 0x300 before the 0x301 builder."""
        return self._trial(sv, zoom, av, tv, None)

    def low_gain(self, sv):
        """Native 1.030 conversion and packing, with B4 label and B7 eligibility."""
        if type(sv) is not int or sv not in (1030, 1113):
            raise ValueError("Expected the B4 ISO 64 or 80 Sv command")
        command = self.trial(sv, av=780)
        # B4 corrected the stock numeric label at Sv 1030. B7 retires that rank.
        native = command["display"]
        return dict(native=native, display=64 if sv == 1030 else native,
                    packed=command["packed"], gain=command["still"], b7=sv == 1113)

    def serial(self, sv, zoom=1, av=768, tv=1536):
        """Run type 7 against the recorded I/O contract, with scripted status reads."""
        import json
        from hashlib import sha256
        from .firmware import ROOT

        if type(sv) is not int or sv not in (947, 1194):
            raise ValueError("Only the ISO 50 and 100 reference traces are qualified")
        raw = (ROOT / "analysis/c720uz-fast/results.json").read_bytes()
        if sha256(raw).hexdigest() != "f9862bb673c8cf05afb63ec1474f0adc6a5fb67cb4c1f64edec2f5e50d42c7ff":
            raise ValueError("Unrecognized USER 1.030 serial reference")
        trace = next(row["io"] for row in json.loads(raw)["gains"] if row["sv"] == sv)
        expected = [(pc, {"R": "read", "W": "write"}[op], addr, 4, value)
                    for pc, op, addr, value in trace]
        return self._trial(sv, zoom, av, tv, expected)

    def meter(self, sv, mode, bv=1500):
        """Native PASM solver, synthetic fixed zoom and scene, no flash."""
        if (type(sv) is not int or sv not in (947, 1194) or mode not in tuple("PASM")
                or type(bv) is not int or bv not in (0, 1500)):
            raise ValueError("Outside paired USER 1.030 metering controls")
        t = _Session(self.image, self.defaults)
        a = BASE + 0x800
        put = t.bus.put
        put(a + 5, bytes(["PASM".index(mode)]))
        put(a + 12, b"\x01")
        put(a + 30, struct.pack("<h", bv))
        put(word(2403), struct.pack("<I", 2))
        put(a + 96, struct.pack("<hhhh", 1536, sv, 768, 0))
        for i in range(4):
            put(word(4319 + i), struct.pack("<I", a + 96 + 2 * i))
        t.call(0x6F4A8, a + 16)
        assert t.bus.access(0, a + 18, 2) == sv
        t.segment(0x4005296C, a)
        return struct.unpack("<hhh", t.bus.read(a + 50, 6))

    def _trial(self, sv, zoom, av, tv, expected):
        if (
            any(type(x) is not int for x in (sv, zoom, av, tv))
            or not 1 <= zoom <= 46
            or not (sv == 0 or 683 <= sv <= 2646)
            or not 768 <= av <= 1707
            or not -1024 <= tv <= 2816
        ):
            raise ValueError("Exposure outside the bounded fixture")
        t = _Session(self.image, self.defaults)
        b = t.bus
        mem = b.access
        call = t.call

        def load(ptr, fmt):
            return struct.unpack("<" + fmt, b.read(ptr, struct.calcsize("<" + fmt)))

        def put(ptr, fmt, *args):
            b.put(ptr, struct.pack("<" + fmt, *args))

        a = BASE + 0x800
        # M, flash off, synthetic scene and requested properties in RAM.
        put(a + 5, "B", 3)
        put(a + 12, "B", zoom)
        put(a + 96, "hhhh", tv, sv, av, 0)
        for i in range(4):
            put(word(4319 + i), "I", a + 96 + 2 * i)
        call(0x6F4A8, a + 16)
        assert load(a + 16, "hhhh") == (tv, sv, av, 0)
        cpu = t.segment(0x4005296C, a)
        triple = load(a + 50, "hhh")
        chosen = sv or 1195
        assert triple == (tv, chosen, max(av, load(0x40847630 + 2 * (zoom - 1), "h")[0])), triple
        # Supply the solved triple via indexed RAM tags to the native packet builder.
        for i, tag in enumerate([0xA02A, 0xA04A, 0xA03A]):
            put(word(6172 + 2 * (tag >> 4)), "HHI", tag, 1, a + 110 + 2 * i)
            put(a + 110 + 2 * i, "h", triple[i])
        put(word(6172 + 2 * (0xC011 >> 4)), "HHI", 0xC011, 1, a + 120)
        put(a + 120, "B", 3)
        put(word(93488), "I", zoom)
        exp = BASE + 0x300
        call(0x72908, exp)
        assert load(exp, "HhhhI") == (0, *triple, zoom), load(exp, "HhhhI")
        config, items = BASE + 256, BASE + 512
        put(BASE, "III", 7, config, items)
        put(config, "4H", 1, 0, 1, 0)
        put(items, "I", exp)
        # First native subcommand. Stop after the pointer graph is built, before scheduling.
        cpu = t.segment(0x400A3B2C, BASE, 0x400A2C38)
        wrapper = mem(0, cpu.w + 32)
        assert mem(0, wrapper + 2, 2) == 0x300
        packet = mem(0, wrapper + 44) + 4
        assert mem(0, packet) == 0x8D40
        timing = b"".join(
            b.read(mem(0, mem(0, packet + i * 4) + 4), n) for i, n in [(12, 8), (14, 20), (19, 8)]
        )
        # Supply success for the first scheduling operation, then resume at its caller.
        # Reuse the second wrapper created in the original guest frame.
        # 0x400a2c38 is inside A2C00 (-6) and A2BCC (-4), A3BA0 W[20] is second wrapper.
        second = cpu.w + 4 * (6 + 4 + 20)
        assert load(second, "H")[0] == 7 and mem(0, second + 4) == items
        cpu = st20.CPU(b, 0x400A3C64, cpu.w + 40, 0)
        cpu.run(
            0x400A2C38,
            limit=15000,
            seconds=1,
            hooks={pc: t.service for pc in (t.divide, t.allocate, *t.sync)},
        )
        assert mem(0, cpu.w + 32) == second and mem(0, second + 2, 2) == 0x301
        packet = mem(0, second + 44) + 4
        mask = mem(0, packet)
        assert mask & 0x1000
        desc = mem(0, packet + 16 * 4)
        assert mem(0, desc, 2) == 7, load(desc, "3I")
        payload = mem(0, desc + 4)
        values = load(payload, "6H")
        code = values[1]
        assert code == call(0xA169C, chosen)
        alt = call(0xA1768, chosen)

        # Actual packer, with no transfer or device access.
        packed = BASE + 0xA00
        call(0x9DC90, payload, packed)
        assert (mem(0, packed + 2, 2) & 1023) == code
        # Use the same numeric lookup as the EXIF field and the live text formatter.
        result = t.segment(0x40066BA4, chosen).a
        row = dict(
            sv=sv,
            applied=chosen,
            tv=tv,
            zoom=zoom,
            av=triple[2],
            display=result,
            timing=timing.hex(),
            mask=hex(mask),
            fields=values,
            packed=b.read(packed, 10).hex(),
            still=code,
            other=alt,
            divisions=t.divisions,
        )
        if expected is not None:
            from .c720_board import Script
            bus_script = Script([(op, int(addr, 16), size, val)
                                 for _, op, addr, size, val in expected])
            b.device = bus_script
            try:
                t.segment(0x4009DC54, desc, 0x4009DC7F)
            finally:
                b.device = None
            if bus_script.log != expected:
                raise RuntimeError("Serial driver diverged from the reviewed PC and transfer sequence")
            row["io"] = bus_script.log
        return row
