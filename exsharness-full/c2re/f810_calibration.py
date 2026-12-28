"""Read-only synthetic EVR and application-only boundary controls."""

import ctypes
import struct
from .f810_xd import (
    Machine,
    Flow,
    checked_source,
    sha,
    END,
    START,
    BLOCK,
    BUF,
    U32,
    u,
    signed_va,
    physical,
    candidate,
)

TAIL = 0xBFFD0000
EVR = 0x802AF370
FULL = 0x800000
OUT = 0x80307C80
SAMPLE = 0x805D1000


def fixture(image, valid):
    # Artificial data for the entire unknown range, including five 8 KiB EVR blocks.
    t = bytearray(b"".join(U32(i) for i in range(END, FULL, 4)))
    m = memoryview(t)[0x20000:0x2A000]
    m[:0x6800] = image.read(0x80262830, 0x6800)
    m[0x202:0x204] = bytes.fromhex("55aa" if valid else "0000")
    m[0x1BC:0x1BF] = bytes.fromhex("0153ff")
    m[0xF40:0xF42] = bytes([1, 0])
    m[0xF4A:0xF4C] = bytes(2)
    m[0x7000:0x7004] = U32((1 << 29) | (4 << 16) | 4)
    m[0xD80] = 83
    return bytes(t)


def attach(m, tail):
    assert len(tail) == FULL - END
    # Read-only mapping immediately after the xD NOR model. No callbacks for writes.
    # Bind preinitialized storage. Neither the host nor the guest writes
    # to the mapped range. Keep its backing alive for the lifetime of the CPU.
    cpu = m.cpu
    cpu.tail_backing = ctypes.create_string_buffer(tail, len(tail))
    cpu.mem_map_ptr(physical(TAIL), len(tail), u.UC_PROT_READ, ctypes.addressof(cpu.tail_backing))
    m.cpu.mem_map(0x2B0000, 0x9000, 3)


def consumer(image, stock, tail, valid):
    m = Machine(image, None, stock)
    attach(m, tail)
    m.init()
    assert m.invoke(0x800AC628, OUT) == 0 and m.word(OUT) == 0xBFFF0000
    m.put(EVR, b"\xa5" * 0xA000)
    assert m.invoke(0x800AAD90) == 0
    mirror = m.get(EVR, 0xA000)
    baseline = tail[0x20000:0x2A000]
    want = bytearray(baseline if valid else image.read(0x80262830, 0x6800) + bytes(0x3800))
    want[0x1BC:0x1BE] = bytes.fromhex("0154")
    assert mirror == want
    assert m.invoke(0x800AB1FC) == EVR + 0x7000
    assert m.invoke(0x800AB1EC) == EVR + 0x6800
    gain = m.invoke(0x80185278, 7)
    assert gain == (230 if valid else 200)
    # Eight 16-bit samples per row, centre x=4, y=4, horizontal Â±1 and vertical Â±2.
    grid = [0] * 64
    grid[36], grid[35], grid[37], grid[20], grid[52] = 4095, 120, 240, 360, 480
    m.put(SAMPLE, struct.pack("<64H", *grid))
    m.put(OUT + 4, U32(SAMPLE))
    m.put(OUT + 12, U32(16))
    m.invoke(0x80143154, 0, OUT)
    expected = list(grid)
    if valid:
        expected[36] = (120 + 240 + 360 + 480) // 4
    assert m.get(SAMPLE, 128) == struct.pack("<64H", *expected)
    assert m.get(TAIL, len(tail)) == tail and not m.nor.erases and not m.nor.program
    return dict(
        valid_marker=valid,
        stored_sha=sha(baseline),
        mirror_sha=sha(mirror),
        differences=sum(a != b for a, b in zip(mirror, baseline)),
        pixel_before=4095,
        pixel_after=expected[36],
        iso800_lookup=gain,
        tail_sha=sha(m.get(TAIL, len(tail))),
    )


class Service(Machine):
    """Trace the camera-side SU525.bin handler. Stop actual program operations at call boundaries."""

    def __init__(self, image, stock, tail):
        super().__init__(image, None, stock)
        attach(self, tail)
        self.writes = []
        self.markers = []
        self.cleanup = 0
        for pc in (0x800AD494, 0x800AD110, 0x801D4390):
            self.cpu.hook_add(u.UC_HOOK_CODE, self.stop, begin=signed_va(pc), end=signed_va(pc))

    def service(self, pc, args):
        a, b, c, d = args
        if pc == 0x800AD494:
            self.markers.append([b, c, d, self.get(a, d).hex()])
        elif pc == 0x800AD110:
            self.writes.append([b, c, hex(a)])
        elif pc == 0x801D4390:
            self.cleanup += 1
        else:
            return super().service(pc, args)
        return 0


def usb(image, stock, tail):
    m = Service(image, stock, tail)
    m.put(EVR, tail[0x20000:0x2A000])
    m.put(BUF, image.data)
    result = m.invoke(0x801D4180, BUF, len(image.data))
    assert result == 0 and m.cleanup == 1
    assert m.writes == [[i, BLOCK, hex(BUF + 512 + i * BLOCK)] for i in range(125)]
    assert m.markers == [[124, 65534, 2, "8888"], [124, 65520, 4, "00000000"]]
    assert m.get(TAIL, len(tail)) == tail
    return dict(markers=m.markers, requested_blocks=m.writes, program_calls_stubbed=True)


def xd(image, stock, tail):
    # Exercise the last writable sector directly adjacent to the unknown tail.
    desired = bytearray(stock)
    desired[END - 64] ^= 1
    desired = bytes(desired)
    assert desired[:START] == stock[:START] and desired[:-64] == stock[:-64]
    m = Flow(image, candidate(desired), stock)
    attach(m, tail)
    m.start()
    assert m.word(0x802D35EC) == 0
    assert m.send(3) == 3 and m.apply() == 0
    assert m.half(0x802F493A) == 8 and m.events[-2] == ["ui", "0x60d"]
    assert m.nor.data == desired and m.nor.erases == [124] and m.nor.program == {124: 32768}
    assert [a[2] for a in m.progress if a[0] == 3 and a[2]] == list(range(1, 118))
    after = m.get(TAIL, len(tail))
    assert after == tail
    out = dict(
        only_difference=hex(END - 64),
        erases=m.nor.erases,
        halfwords=dict(m.nor.program),
        last_step=m.progress[-1],
        payload_sha=sha(m.nor.data),
        tail_sha=sha(after),
    )
    return out, bytes(m.nor.data), after, m.workarounds


def run():
    image = checked_source()
    stock = image.data[512:]
    assert len(stock) == END
    tail = fixture(image, True)
    pre = consumer(image, stock, tail, True)
    bad = consumer(image, stock, fixture(image, False), False)
    usb_trace = usb(image, stock, tail)
    xd_trace, array, newtail, workarounds = xd(image, stock, tail)
    post = consumer(image, array, newtail, True)
    assert pre == post and checked_source().data == image.data
    return dict(
        physical=False,
        stock=sha(image.data),
        unicorn=u.__version__,
        tail_is_synthetic=True,
        pre=pre,
        post=post,
        invalid_marker=bad,
        xd=xd_trace,
        usb=usb_trace,
        workarounds=workarounds,
    )
