"""Isolated SU-525 negative preflight with a synthetic 132-byte header only."""

import struct
from .f810_xd import Flow, UI, COLUMN, U32, u, signed_va, MASK, sha, checked_source, execute, META

LATCH = 0x802D3624
PROBE = struct.pack("<I64sIIII40sII", 0, b"0741", 1, 1, 0, 0, b"", 0, 1)
assert len(PROBE) == 132 and all((~x & 0xFFFFFFFF) != 0 for x in range(256))


def english(image):
    src, length = struct.unpack_from("<II", image.data, len(image.data) - 12)
    assert (src, length) == (0x9FD0D7D0, 0xCCEE0)
    blob = image.data[512 + (src & 0x7FFFFF) :][:length]

    def get(addr, fmt):
        return struct.unpack_from("<" + fmt, blob, addr - 0x81F00000)

    def glyph(ptr):
        off = ptr - 0x81F00000
        if off in (0x10, 0x33BF0):
            return " "
        if off == 0x760:
            return "."
        if off == 0x10F0:
            return "?"
        if 0x1210 <= off <= 0x2020 and (off - 16) % 144 == 0:
            return chr(33 + (off - 16) // 144)
        return "[icon]"

    resources = {}
    for index in range(1, 21):
        count, rows = get(0x81FC31F0 + 8 * index, "II")
        items = []
        for i in range(count):
            x, y, line = get(rows + 8 * i, "HHI")
            p = get(line, "I")[0]
            if p >= 0x81FC0000:
                continue
            text = ""
            for j in range(80):
                p = get(line + 4 * j, "I")[0]
                if not p:
                    break
                text += glyph(p)
            items.append([x, y, text])
        resources[index] = items
    assert resources[10][0][2] == "FIRMWARE UPGRADE OK?"
    assert resources[11][0][2].endswith(" CANCEL")
    assert resources[14][1][2] == "HAS BEEN CANCELED."
    return resources


class Probe(Flow):
    def __init__(self, image, data=PROBE, old=(1, 0x54)):
        super().__init__(image, data, image.data[512:], installed=old)
        self.image = image
        self.cpu.mem_map(0x2F0000, 0x4000, 3)
        self.put(0x802F0D80, U32(UI))
        self.put(0x802F2E34, U32(2))
        self.put(0x802F2DF0, U32(1))
        self.drawing = False
        self.seen = []
        for pc in (
            0x800ACEF4,
            0x800AD110,
            0x8013D7AC,
            0x8013D728,
            0x801CD754,
            0x801CD6B0,
            0x800FBC04,
            0x801F7048,
            0x800C7E14,
            0x800C637C,
            0x800C677C,
            0x800C6BE8,
        ):
            self.cpu.hook_add(u.UC_HOOK_CODE, self.stop, begin=signed_va(pc), end=signed_va(pc))

    def stop(self, cpu, pc, size, user):
        address = pc & MASK
        if self.drawing and address == 0x801F66E0:
            return
        if address in (0x8013D728, 0x801CD6B0, 0x801CD754):
            self.seen.append(hex(address))
            return
        super().stop(cpu, pc, size, user)

    def service(self, pc, args):
        a, b, c, d = args
        if pc in (0x800ACEF4, 0x800AD110, 0x8013D7AC):
            raise AssertionError("entered flash path")
        if pc == 0x800FBC04:
            assert a == 0x102E
            return 0
        if pc == 0x801F7048:
            self.code = a & 255
            return 0
        if pc == 0x800C7E14:
            if c < 29:
                self.ids.append(c)
            if c == 0x81FC27D0:
                self.highlight.append(a)
            return 0
        if pc == 0x800C637C:
            if a == 0x80296278:
                self.labels.append(self.get(b, 12).split(bytes(1))[0].decode())
            return 0
        if pc in (0x800C677C, 0x800C6BE8):
            return 0
        return super().service(pc, args)

    def render(self, message):
        self.code = None
        self.ids, self.labels, self.highlight = [], [], []
        self.drawing = True
        self.invoke(0x801F66E0, message, 0)
        pc = struct.unpack("<I", self.image.read(0x8029576C + self.code * 4, 4))[0]
        self.invoke(pc)
        self.drawing = False
        return dict(
            entry=hex(pc), resources=self.ids, versions=self.labels, highlight=self.highlight
        )

    def verify_untouched(self):
        assert self.get(LATCH, 1) == bytes(1)
        assert not self.nor.erases and not self.nor.program and self.nor.array_reads == 0
        assert self.nor.data == self.image.data[512:]


def run():
    image = checked_source()
    lo, hi = 0x802A4D40, 0x803087A0
    clear = execute(
        image,
        0x8008D000,
        ram=[(lo, hi - lo)],
        data=[(lo, bytes([0xA5]) * (hi - lo))],
        reads=[(lo, 4), (LATCH, 4), (hi - 4, 4)],
        limit=1000000,
        timeout_ms=10000,
        stops=(0x8008D024,),
    )
    assert clear["readback"] == ["00000000"] * 3
    report = dict(
        stock=sha(image.data),
        probe=sha(PROBE),
        length=len(PROBE),
        physical=False,
        startup=clear,
        resources=english(image),
        cases={},
    )
    # Commands past the first choice are emulator controls only.
    for name, keys, states in [
        ("cancel-opening", [47], [8]),
        ("default-cancel", [3, 3], [3, 8]),
        ("back-at-choice", [3, 47, 3], [3, 3, 8]),
        ("right-restores-cancel", [3, 6, 7, 3], [3, 4, 3, 8]),
        ("back-at-warning", [3, 6, 3, 47], [3, 4, 5, 8]),
        ("empty-payload", [3, 6, 3, 3], [3, 4, 5, 6]),
        ("padded-payload", [3, 6, 3, 3], [3, 4, 5, 6]),
        ("no-adapter", [3], [8]),
        ("no-file", [3], [8]),
        ("same-version", [3], [8]),
        ("wrong-model", [3], [8]),
    ]:
        data = {
            "no-file": None,
            "padded-payload": PROBE + b"X",
            "wrong-model": PROBE.replace(b"0741", b"F810"),
        }.get(name, PROBE)
        m = Probe(image, data, (1, 1) if name == "same-version" else (1, 0x54))
        m.start(adapter=name != "no-adapter")
        assert m.half(COLUMN) == 2 and not m.queue
        assert m.events[-2] == ["ui", "0x601"]
        if data:
            assert m.trace == [["open", r"A:\FPUPDATE.DAT"], ["read", 0, 132, 132], ["close"]]
            assert m.get(META, 132) == data[:132]
        for k, state in zip(keys, states):
            assert m.send(k) == state
            if state != 6:
                assert not m.queue and not m.seen
                assert len(m.trace) <= 3
            m.verify_untouched()
        if states[-1] == 6:
            assert m.queue == [("task", 0x603, bytes.fromhex("2111"))]
            assert m.events[-2] == ["ui", "0x60b"] and not m.seen
            m.pump()
            assert m.word(UI + 96) == (3 if name == "empty-payload" else 5)
            assert m.events[-1] == ["notify", "0x102e"]
            assert m.send(0x102E, 0x1121) == 8 and not m.queue
            assert m.events[-2] == ["ui", "0x607"]
        else:
            assert not m.seen and not m.queue
            code = {
                "no-adapter": "0x604",
                "wrong-model": "0x606",
                "same-version": "0x605",
                "no-file": "0x603",
            }.get(name, "0x602")
            assert m.events[-2] == ["ui", code]
        m.verify_untouched()
        report["cases"][name] = dict(
            events=m.events,
            files=m.trace,
            entered=m.seen,
            queue=m.queue,
            status=m.word(UI + 96),
            erases=m.nor.erases,
            programs=dict(m.nor.program),
        )
    m = Probe(image)
    m.start()
    assert m.send(3) == 3
    screens = {hex(i): m.render(i) for i in range(0x601, 0x60B)}
    assert screens["0x608"]["resources"] == [1, 3, 9, 10, 11, 13]
    assert screens["0x608"]["versions"] == [":VER. 1.54", ":VER. 1.01"]
    assert screens["0x608"]["highlight"] == list(range(23, 31))
    assert screens["0x609"]["highlight"] == list(range(15, 19))
    assert screens["0x60a"]["resources"] == [1, 16, 17]
    assert screens["0x602"]["resources"] == [1, 14]
    report["screens"] = screens
    m.verify_untouched()
    report["workarounds"] = {**clear.get("workarounds", {}), **m.workarounds}
    report["scope"] = (
        "Native startup, preflight and menu handlers. Synthetic files and display services, programming forbidden."
    )
    return report
