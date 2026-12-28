"""Experimental host gesture routing into the original SU-525 F action.

The UI and setting routines are guest code. The adapter, task tokens, settings
shadow and composed horizontal layouts are synthetic. No real buttons or LCD.
"""

import struct
from .f810_board import service
from .f810_xd import Machine, checked_source, U32, signed_va, MASK, u, r, execute, sha

EVENT, FIELDS = 0x802F50F4, 0x80307A7C
STATE, DIAL = 0x802F48DA, 0x802F483A
ISO, DRIVE = FIELDS + 0x68, FIELDS + 0x40
CURSOR = 0x802F5EBF


class Slider(Machine):
    def __init__(self, image, mode, adapt=False):
        super().__init__(image, None, image.data[512:])
        self.image = image
        self.adapt = adapt
        self.record = []
        self.settings = bytes(0x20)
        self.cpu.mem_map(0x2F0000, 0x4000, 3)
        for pc in [
            0x800AA630,
            0x8025822C,
            0x802530D8,
            0x800FDAF8,
            0x800FDB24,
            0x80253858,
            0x80253268,
            0x801F7048,
            0x801F7090,
            0x801F70E8,
            0x800FDEF0,
        ]:
            self.cpu.hook_add(u.UC_HOOK_CODE, self.stop, begin=signed_va(pc), end=signed_va(pc))
        self.put(FIELDS, U32(mode))
        self.put(0x802F51B0, U32(0x45))
        self.put(ISO, U32(3))
        self.put(CURSOR, b"\x01\x00\x02")
        self.put(0x802F5EE4, U32(mode))
        self.put(0x802F5F44, b"\x01")
        self.put(0x802F4034, U32(FIELDS))
        self.put(0x802F0D88, U32(0x802F50F0))
        self.put(0x802F4340, U32(0x802F50D0))

    def stop(self, cpu, pc, size, user):
        address = pc & MASK
        if address == 0x801F66E0:
            self.record.append(["display", hex(cpu.reg_read(r.UC_MIPS_REG_A0) & MASK)])
            return
        if address == 0x80253858 and not self.adapt:
            return
        super().stop(cpu, pc, size, user)

    def service(self, pc, args):
        a, b, c, d = args
        if pc == 0x8025822C:
            self.record.append(["assume_available"])
            return 1
        if pc in (0x80253268, 0x802530D8, 0x8025DCC0, 0x800FDEF0, 0x800AA630):
            self.record.append(["boundary", hex(pc)])
            return 0
        if pc == 0x800FDAF8:
            assert a == 0x802F50D0 or 0x81EF0000 <= a < 0x81EFFF00
            self.put(a, self.settings)
            return 0
        if pc == 0x800FDB24:
            assert a == 0x802F50D0 or 0x81EF0000 <= a < 0x81EFFF00
            self.settings = self.get(a, 32)
            self.record.append(["settings", self.settings.hex()])
            return 0
        if pc in (0x801F7048, 0x801F7090, 0x801F70E8):
            self.record.append(["message", hex(a)])
            return 0
        if pc == 0x80253858:
            assert self.adapt and a in (0x12, 0x13, 0x15)
            self.record.append(["adapt", hex(a)])
            # A separate native call with its own stack. This is a host hypothesis.
            if a == 0x15:
                index = self.invoke(0x80257910, 0, 1, secondary=True)
                assert index in range(6)
                self.put(CURSOR, b"\x01\0" + bytes([index]))
                self.put(0x802F5EC4, bytes([max(0, index - 3)]))
            else:
                self.invoke(0x802551D8, 0x10 if a == 0x13 else 0x11, secondary=True)
            return 1
        return super().service(pc, args)

    def event(self, key, flag=0, token=0):
        self.record = []
        self.put(EVENT, U32(key) + U32(token) + U32(flag))
        previous = self.word(ISO)
        value = self.invoke(0x8021514C)
        if self.adapt and previous != 7 and self.word(ISO) == 7:
            # The selector alone leaves an illegal high-resolution setting.
            # Run the entire F action after selection, before reporting success.
            self.invoke(0x802341B4)

        return dict(
            key=hex(key),
            flag=flag,
            result=value,
            row=self.get(DIAL, 1)[0],
            state=self.get(STATE, 1)[0],
            iso=self.word(ISO),
            drive=self.word(DRIVE),
            cursor=self.get(CURSOR, 15).hex(),
            events=self.record,
        )


CALLS = {
    0x801F827C,
    0x801F8478,
    0x801F84F4,
    0x80208010,
    0x80203960,
    0x8020ACB0,
    0x8020AE30,
    0x800CDFDC,
    0x8020E5A8,
    0x80207E70,
    0x8020E74C,
    0x800CFA74,
    0x8020E998,
    0x8020ABF4,
    0x8020E6F8,
    0x800CE46C,
    0x800CE848,
    0x8020EB90,
    0x80207EC8,
    0x8020860C,
}


class Draw(Slider):
    def __init__(self, image):
        super().__init__(image, 6)
        for pc in CALLS:
            self.cpu.hook_add(u.UC_HOOK_CODE, self.stop, begin=signed_va(pc), end=signed_va(pc))

    def service(self, pc, args):
        if pc not in CALLS:
            return super().service(pc, args)
        a, b, c, d = args
        if pc == 0x800CDFDC:
            fmt = self.image.read(a, 4).split(b"\0")[0].decode()
            arg = self.image.read(b, 4).split(b"\0")[0].decode() if fmt == "%s" else b
            self.record.append(["format", fmt, arg])
        elif pc == 0x800CFA74:
            self.record.append(["draw", a, b, hex(c)])
        elif pc == 0x800CE46C:
            self.record.append(["frame", a, b, c, d])
        else:
            self.record.append(["helper", hex(pc)])
        return 0

    def draw(self, which, index):
        self.record = []
        if which == "burst":
            self.put(DRIVE, U32(index))
            addr = 0x801F9FCC
        else:
            assert which == "iso"
            self.put(DRIVE, U32(0))
            top = max(0, index - 3)
            self.put(0x802F5ECB, bytes([index - top, 1, top]))
            addr = 0x802014FC
        self.invoke(addr)
        return self.record


def rendering(image):
    m = Draw(image)
    iso = [m.draw("iso", i) for i in range(6)]
    labels = list(dict.fromkeys(e[2] for page in iso for e in page if e[:2] == ["format", "%s"]))
    assert labels == [" 80", "100", "200", "400", "800"]
    m.put(FIELDS, U32(0))
    burst = [m.draw("burst", i) for i in range(5)]
    # Host composition only. Exclude burst-only glyphs and warnings.
    layouts = []
    for selected, commands in enumerate(burst):
        slots = [c for c in commands if c[0] == "draw" and c[2] == 10][:6]
        assert [c[1:3] for c in slots[:5]] == [[11 + i * 5, 10] for i in range(5)]
        assert slots[5] == slots[selected]
        frame = [c for c in commands if c[0] == "frame"]
        assert frame == [["frame", 10, 10, 33, 11]] * 2
        arrows = [c for c in commands if c[0] == "draw" and c[3] in ("0x9fc5dc28", "0x9fc5dc30")]
        x = slots[selected][1]
        assert sorted(c[1] for c in arrows) == ([x - 1] if selected else []) + (
            [x + 3] if selected < 4 else []
        )
        labels_at = []
        for i in [*range(5), selected]:
            labels_at.extend(
                [
                    ["format", "%ix", slots[i][1]],
                    ["format", "%iy", slots[i][2]],
                    ["format", "%s", labels[i]],
                ]
            )
        layouts.append(dict(selected=int(labels[selected]), commands=labels_at + arrows + frame))
    return dict(native_burst=burst, native_iso=iso, host_layouts=layouts)


def trial(image, adapt):
    m = Slider(image, 6, adapt)
    events = [
        m.event(*key)
        for key in [(24,), (0x80F, 0, 0x45), (26,), (26,), (27,), (24, 128), (0x80F, 0, 0x45)]
    ]
    assert [v["state"] for v in events] == [1, 2, 2, 2, 2, 7, 0]
    assert [v["row"] for v in events] == [6, 1, 4, 4, 5, 7, 1]
    assert [v["drive"] for v in events] == ([0] * 7 if adapt else [0, 0, 1, 2, 1, 1, 1])
    assert [v["iso"] for v in events] == ([3, 3, 5, 6, 5, 5, 5] if adapt else [3] * 7)
    for i in (0, 2, 3, 4):
        if adapt:
            if i:
                assert ["message", "0x4327"] in events[i]["events"]
            events[i]["host_layout_index"] = [2, 3, 5, 6, 7].index(events[i]["iso"])
        else:
            assert ["message", "0x30c"] in events[i]["events"]
    return events


def mode_map(image):
    results = {}
    for name, key, expected in [
        ("Auto", 0x101, 0),
        ("P", 0x108, 6),
        ("S", 0x109, 7),
        ("A", 0x10A, 8),
        ("M", 0x10B, 9),
    ]:
        result = execute(
            image,
            0x802119EC,
            ram=[(0x802F5000, 4096), (0x80307000, 4096)],
            data=[(EVENT, U32(key)), (FIELDS, U32(99))],
            reads=[(FIELDS, 4)],
            stops=(0x80255D1C,),
        )
        assert result["readback"] == [U32(expected).hex()]
        results[name] = dict(key=hex(key), field=expected, trace=result)
    return results


def bounds(image, mode, drive=0, context=0):
    m = Slider(image, mode, True)
    m.put(DRIVE, U32(drive))
    m.put(SIZE, U32(1))
    m.put(QUALITY, U32(1))
    assert m.event(24)["state"] == 1 and m.event(0x80F, 0, 0x45)["state"] == 2
    # Change context only inside the sensitivity path to isolate its clamp.
    m.put(0x802F4F90, U32(context))
    codes = [m.event(k)["iso"] for k in [27] * 3 + [26] * 6]
    assert m.word(DRIVE) == drive
    low = 0 if mode in (0, 1) and not context else 2
    high = 6 if context or drive == 4 else 7
    choices = [i for i in (0, 2, 3, 5, 6, 7) if low <= i <= high]
    assert codes == [2, low, low] + (choices[1:] + [high] * 6)[:6], codes
    return dict(mode=mode, drive=drive, context=context, codes=codes)


SIZE, QUALITY, ASPECT = FIELDS + 0x58, FIELDS + 0x60, 0x802F5F44


def settings(im):
    results = []
    for source in (0, 1):
        info = service(im, 0x1A0002, (1, source))
        reply = bytes.fromhex(info["readback"][0])
        assert reply[4:12] == bytes(8) and struct.unpack_from("<3I", reply, 24) == (
            0,
            0xA000,
            0x100,
        )
        results.append(info)
    m = Machine(im, None, im.data[512:])
    m.init()
    out = 0x80307C80
    assert m.invoke(0x800AC628, out) == 0
    base = m.word(out)
    assert base == 0xBFFF0000
    assert m.invoke(0x800ACB58, 0, out, out + 4) == 0
    extra, length = m.word(out), m.word(out + 4)
    assert (extra, length) == (0xBFFFC000, 8192)
    assert not m.nor.erases and not m.nor.program
    assert struct.unpack("<4I", im.read(0x80282330, 16)) == (0, 0xA000, 0xA04CF400, 0x800000)
    return dict(
        info=results,
        stored_base=hex(base),
        secondary_base=hex(extra),
        secondary_descriptor_bytes=length,
        staging_buffer="0xa04cf400",
        staging_bytes=0x800000,
        actual_storage_read=False,
    )


def limits(im):
    m = Slider(im, 6)
    dims = {}
    for i in range(12):
        s, q, _, x, y, _ = struct.unpack("<6I", im.read(0x8026F1C8 + i * 24, 24))
        dims[s, q] = [x, y]
    cache = 0x802F49F8 + 0x8C * m.invoke(0x80259B5C)
    records = []
    for aspect in (1, 2):
        m.put(ASPECT, bytes([aspect]))
        for row in range(6):
            size, q = struct.unpack("<II", im.read(0x802A1E50 + 16 * row + 8 * (aspect - 1), 8))
            assert m.invoke(0x802588F4, size, q) == row
            for iso in (6, 7):
                m.put(CURSOR, bytes([1]))
                m.put(SIZE, U32(size))
                m.put(QUALITY, U32(q))
                m.put(ISO, U32(iso))
                m.put(cache, U32(size))
                m.put(cache + 8, U32(q))
                change = m.invoke(0x80255880)
                selected = m.word(SIZE), m.word(QUALITY)
                expect = iso == 7 and row < 3
                assert change == int(expect), (aspect, row, iso, change, selected)
                assert selected == (((2, 1) if aspect == 1 else (10, 1)) if expect else (size, q))
                result = execute(
                    im,
                    0x8025616C,
                    ram=[(FIELDS, 0x100), (ASPECT, 1)],
                    data=[
                        (FIELDS, U32(6)),
                        (ISO, U32(iso)),
                        (SIZE, U32(size)),
                        (QUALITY, U32(q)),
                        (ASPECT, bytes([aspect])),
                    ],
                    reads=[(SIZE, 4), (QUALITY, 4)],
                    stops=(0x80256244,),
                )
                assert result["readback"] == [U32(v).hex() for v in selected]
                records.append(
                    dict(
                        aspect=aspect,
                        row=row,
                        iso_code=iso,
                        input=[size, q],
                        pixels=dims[size, q],
                        menu_change=change,
                        menu_result=selected,
                        mode_result=result["readback"],
                        output_pixels=dims[selected],
                    )
                )
    return records


def dial(im, aspect):
    m = Slider(im, 6, True)
    m.put(ASPECT, bytes([aspect]))
    original = 1 if aspect == 1 else 8
    m.put(SIZE, U32(original))
    m.put(QUALITY, U32(1))
    seq = []
    for key in [(24,), (0x80F, 0, 0x45), (26,), (26,), (26,)]:
        row = m.event(*key)
        seq.append([row["iso"], m.word(SIZE), m.word(QUALITY)])

    assert seq == [[code, original, 1] for code in (3, 3, 5, 6)] + [
        [7, 2 if aspect == 1 else 10, 1]
    ]
    assert ["message", "0x311"] in m.record
    return dict(aspect=aspect, drive_adapter=seq, events=m.record, workarounds=m.workarounds)


def run():
    image = checked_source()
    assert struct.unpack("<6I", image.read(0x802A1658, 24)) == (0, 2, 3, 5, 6, 7)
    dials = [dial(image, i) for i in (1, 2)]
    return dict(
        stock=sha(image.data),
        unicorn=u.__version__,
        physical=False,
        workarounds=dials[0]["workarounds"],
        settings=settings(image),
        cases=limits(image),
        modes=mode_map(image),
        rendering=rendering(image),
        drive=trial(image, False),
        adapter=trial(image, True),
        dial=dials,
        limits=[bounds(image, i) for i in range(10)]
        + [bounds(image, 6, 4), bounds(image, 6, 0, 1)],
    )
