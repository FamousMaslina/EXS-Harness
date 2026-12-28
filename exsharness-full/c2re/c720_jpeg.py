"""USER 1.030 JPEG parameters. No entropy coding, DMA or card commit."""

from . import c720 as cam, st20
from .c720_1030 import Installed

G = 0xC00C3000
W = cam.STACK
JOB = 0xC0010000
MSG = 0xC0011000
DESC = 0xC0012000
ENC = 0xC0013000
T = G + 4 * 2007


class TableSink:
    """Bounded write-only device up to the native stop before entropy setup."""

    BASE = 0x20044000

    def __init__(self):
        self.words = {}

    def handles(self, addr):
        return (
            addr in (0x20030044, 0x20040000)
            or self.BASE <= addr < self.BASE + 512
            or 0x20048000 <= addr < 0x20048200
        )

    def transfer(self, pc, addr, width, value):
        if (
            not self.handles(addr)
            or addr % 4
            or width != 4
            or type(value) is not int
            or not 0 <= value < 2**32
        ):
            raise ValueError(f"Unqualified JPEG transfer at {pc:#x}: {addr:#x}/{width}")
        if self.BASE <= addr < self.BASE + 512 and (value > 255 or addr in self.words):
            raise ValueError("Invalid or repeated quantization coefficient")
        self.words[addr] = value

    def quantizers(self):
        try:
            return bytes(self.words[self.BASE + 4 * i] for i in range(128))
        except KeyError as error:
            raise ValueError("Incomplete quantization pair") from error


class JpegJob:
    """Isolate a job's scratch RAM, messages and callbacks from every other job."""

    def __init__(self, image=None):
        self.image = image or Installed()

    def put(self, addr, v, w=4):
        self.bus.access(0, addr, w, v)

    def get(self, addr, w=4):
        return self.bus.access(0, addr, w)

    def call(self, pc, *args):
        return cam.call(self.bus, 0x40000000 + pc, [G, *args], limit=25000, seconds=1).a

    def run(self, pc, stop, a=0, w=W):
        cpu = st20.CPU(self.bus, 0x40000000 + pc, w, a)

        def div(x):
            assert x.b > 0
            x.a //= x.b
            x.pc = self.get(x.w)
            return True

        cpu.run(0x40000000 + stop, limit=25000, seconds=1, hooks={0x400A4CFC: div})
        return cpu

    def frame(self, vals):
        for offset, val in vals.items():
            self.put(W + 4 * offset, val)

    def setup(self, mode, budget=None, seed=None):
        if mode not in (1, 2) or (
            budget is not None and (type(budget) is not int or not 0x3800 < budget <= 0xFFFF * 8192)
        ):
            raise ValueError("Invalid mode or byte reservation")
        self.bus = self.image.bus()
        assert self.bus.read(0x4003458C, 12) == b"  HQ\0\0\0\0 SHQ"
        for tag, offset in [
            (0x8261, 0xEEBC),
            (0x5E34, 0xA5D0),
            (0x5E42, 0xA614),
            (0x5E52, 0xA63C),
            (0x5E62, 0xA664),
            (0x5EA1, 0xA68C),
        ]:
            rom = 0x40840000 + offset
            assert self.get(rom, 2) == tag
            ptr = G + 4 * (6172 + 2 * (tag >> 4))
            dest = 0xC0020000 + offset
            self.bus.put(dest, self.bus.read(rom, 4 + self.get(rom + 2, 2) * (tag & 15)))
            self.put(ptr, self.get(rom))
            self.put(ptr + 4, dest + 4)
        index = self.call(0x6579C, mode)
        for tag, x in [(0x5E34, budget), (0x5E42, seed)]:
            if x is not None:
                self.call(0x7983C, tag, 0, index, x)
                assert self.call(0x797DC, tag, 0, index) == x
        self.frame({6: JOB, 10: mode, 23: W + 27 * 4, 88: G})
        self.run(0x6547E, 0x654BB)
        self.bus.put(MSG, self.bus.read(W + 48, 48))
        self.bus.put(DESC, self.bus.read(W + 108, 32))
        self.put(MSG + 44, DESC)
        assert (
            self.get(MSG + 33, 1) == index
            and self.get(DESC + 4) == self.call(0x65784, index) - 0x3800
        )
        assert self.get(DESC + 2, 1) == 10 and self.get(DESC + 17, 1) == self.get(DESC + 19, 1) == 0
        self.put(MSG, 1, 2)
        self.put(MSG + 2, 128, 2)

    def select(self):
        self.frame({5: ENC, 6: MSG, 8: 1033, 11: DESC, 23: G})
        self.run(0x57398, 0x57448)
        return self.get(ENC + 76)

    # Native packer for two 64-entry quantizers, ending before the second entropy table loop.
    def submit(self):
        scale = self.select()
        self.call(0x5A878, scale)
        q = self.bus.read(T, 128)
        ref = self.bus.read(0x40845D88, 128)
        assert q == bytes(max(1, min(255, (k * scale + 255) // 256)) for k in ref)
        sink = TableSink()
        self.bus.device = sink
        try:
            cam.call(
                self.bus, 0x4005A4B8, [G, ENC, 0xC0014000], stop=0x40055343, limit=8000, seconds=1
            )
        finally:
            self.bus.device = None
        assert sink.quantizers() == q
        return scale

    def finish(self, size):
        self.put(ENC + 80, size)
        self.frame({3: MSG + 2, 5: ENC, 6: MSG, 11: DESC, 23: G})
        retry = (self.get(ENC + 71, 1) == 1 or size > self.get(DESC + 4)) and self.get(
            MSG + 32, 1
        ) < self.get(DESC + 2, 1)
        self.run(0x57C10, 0x58283 if retry else 0x57C9C)
        if not retry:
            assert self.get(DESC + 4) == size and self.get(G + 1852 * 4) == self.get(DESC + 20)
        return self.get(DESC + 20), self.get(MSG + 32, 1)

    def reserve(self, mode, free, budget=None):
        if type(free) is not int or not 0 <= free <= 65535:
            raise ValueError("Expected a 16-bit free cluster count")
        self.setup(mode, budget)
        self.put(G + 5923 * 4, JOB)
        self.put(JOB + 140, mode, 2)
        self.put(G + 82767 * 4 + 32, 13)
        self.put(G + 82767 * 4 + 36, 8191)
        self.put(G + 84832 * 4, free, 2)
        expected = (self.get(DESC + 4) + 0x3800 + 8191) // 8192
        logs = []

        def ack(cpu):
            logs.append(hex(cpu.pc))
            cpu.a = 0
            cpu.pc = self.get(cpu.w)
            return True

        self.put(W, st20.RETURN)
        cpu = st20.CPU(self.bus, 0x40072088, W, G, 0)
        cpu.run(st20.RETURN, limit=8000, seconds=1, hooks={0x400A5150: ack, 0x400A5164: ack})
        assert cpu.w == W and logs == ["0x400a5150", "0x400a5164"]
        assert self.get(JOB + 176, 2) == expected and self.get(JOB + 178, 2) == 0
        assert cpu.a == (0 if free >= expected else 0xE06)
        assert self.get(G + 82750 * 4) == (JOB if free >= expected else 0)
        return dict(mode=mode, bytes=expected * 8192, needed=expected, free=free, status=hex(cpu.a))

    def capture(self, mode, counts, *, scale=None, budget=None, seed=None, previous=None):
        for value in (scale, seed, previous):
            if value is not None and (type(value) is not int or not 1 <= value <= 255):
                raise ValueError("Scale must fit a positive byte")
        if scale is not None and previous is not None:
            raise ValueError("Choose explicit scale or previous scale")
        if not 1 <= len(counts) <= 10 or any(
            type(n) is not int or not 0 <= n <= 0xFFFFFFFF for n in counts
        ):
            raise ValueError("Supply one unsigned byte count per bounded encoder pass")
        self.setup(mode, budget, seed)
        if scale is not None or previous is not None:
            self.put(DESC + 17, 1, 1)
            self.put(DESC + 19, 2 if scale is not None else 1, 1)
            if previous is not None:
                self.put(G + 1852 * 4, previous)
            else:
                self.put(DESC + 20, scale)
        result = dict(
            synthetic_counts=True,
            hardware=False,
            mode=mode,
            index=self.get(MSG + 33, 1),
            limit=self.get(DESC + 4),
            requested=scale,
            seed=seed,
            previous=previous,
            passes=[],
        )
        for i, size in enumerate(counts):
            value = self.submit()
            kind = self.get(ENC + 71, 1)
            assert self.get(ENC + 80) == result["limit"]
            if i == 0:
                expected = scale or previous or seed or {1: 16, 2: 24}[mode]
                assert value == expected and kind == (2 if scale or previous else 1)
            else:
                assert value == result["passes"][-1]["next_scale"] and kind == 2
            new, attempt = self.finish(size)
            again = kind == 1 or size > result["limit"]
            assert attempt == i + int(again)
            if again != (i + 1 < len(counts)):
                raise ValueError(
                    "Wrong number of injected encoder counts for native retry decision"
                )
            result["passes"].append(
                dict(
                    kind=kind,
                    scale=value,
                    injected_count=size,
                    retry=again,
                    next_scale=new if again else None,
                )
            )
        return result
