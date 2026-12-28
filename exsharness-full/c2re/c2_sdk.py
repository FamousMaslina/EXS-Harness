"""C-2 Global/Japan marker and picker replay with simulated media and MCU."""

from struct import unpack
from unicorn import sparc_const as r
from .firmware import load_firmware
from .sparc import NativeBlocks, new_cpu

if not __debug__:
    raise RuntimeError("Run C-2 fixtures with assertions enabled")

SP, END, DATA = 0x201E00, 0x210000, 0x220000
RAM, SIZE = 0x17DC000, 0x24000
TAG, FLAG, SELECTOR = 0x17F0799, 0x17E1DD9, 0x17DD8C9
CBW, CLASS = 0x17E3CA0, 0x17F074A
MEDIUM, READY = 0x17DC100, 0x17DC0FC
O = [getattr(r, f"UC_SPARC_REG_O{i}") for i in range(8)]


class Replay:
    def __init__(self, fw, ram=None):
        if fw.region not in ("global", "japan") or fw != load_firmware(fw.region):
            raise ValueError("Pinned C-2 firmware required")
        if ram is not None and len(ram) != SIZE:
            raise ValueError("Expected complete SDK globals")
        self.fw = fw
        self.delta = 0 if fw.identity()["region"] == "global" else 0x138
        c = self.c = new_cpu()
        c.mem_map(fw.base, (len(fw.payload) + 4095) & ~4095, 5)
        c.mem_write(fw.base, fw.payload)
        c.mem_map(END, 4096, 5)
        c.mem_write(END, bytes.fromhex("01000000") * 2)
        for start, n in [(0x1FE000, 0x4000), (DATA, 4096), (RAM, SIZE)]:
            c.mem_map(start, n, 3)
        if ram is None:
            table = 0xF7EF8 if not self.delta else 0xF7E70
            for i in range(3):
                dst, src, n = unpack(">III", fw.read(table + 12 * i, 12))
                c.mem_write(dst, fw.read(src, n) if src else bytes(n))
            assert self.get(FLAG) == 0 and self.read(TAG, 3) == bytes(3)
        else:
            c.mem_write(RAM, ram)
        c.reg_write(O[6], SP)

    def fork(self):
        # Fresh windows after a fragment stop. Carry just the camera globals.
        return Replay(self.fw, self.read(RAM, SIZE))

    def get(self, a, n=1):
        return int.from_bytes(self.read(a, n), "big")

    def read(self, a, n):
        return bytes(self.c.mem_read(a, n))

    def put(self, a, x, n=1):
        self.c.mem_write(a, x.to_bytes(n, "big"))

    def call(self, pc, args=(), stubs=None, stop=END, frame=0):
        c = self.c
        assert c.reg_read(O[6]) == SP
        c.reg_write(O[7], END - 8)
        for i, v in enumerate(args):
            c.reg_write(O[i], v)
        stubs = stubs or {}
        hooks = set(stubs) | ({stop} if stop != END else set())
        runner = NativeBlocks(c, hooks or {0x1D65C}, END)
        try:
            for _ in range(48):
                hit = runner.run(pc, timeout_us=500000)
                if hit == stop:
                    runner.check_stack(SP - frame)
                    return c.reg_read(O[0])
                assert hit in stubs, (hex(hit), hex(stop))
                pc = c.reg_read(O[7]) + 8
                result = stubs[hit](*(c.reg_read(i) for i in O[:5]))
                c.reg_write(O[0], result & 0xFFFFFFFF)
            raise AssertionError("segment limit")
        finally:
            runner.close()

    def parse(self, first, second="", result=0):
        self.put(0x17E1CC0, DATA, 4)
        buf = bytearray(512)
        for i, text in enumerate((first, second)):
            if len(text) > 256 - 0x59:
                raise ValueError("Marker crosses a 256-byte half")
            if text:
                start = 256 * i + 0x59
                buf[start : start + len(text)] = text.encode("ascii")
        seen = []

        def media(*_):
            assert self.get(0x17E1CB4) == 0xF1 and self.get(0x17E1CB8, 4) == 1
            seen.append(self.get(0x17E1CBC, 4))
            if not result & 15:
                self.c.mem_write(DATA, bytes(buf))
            return result

        rc = self.call(0x1F148, (0,), {0x1D65C: media})
        assert len(seen) == 1 and rc == (8 if result & 15 else 0)
        return self.read(TAG, 3).rstrip(b"\0").decode("ascii")

    def decode(self, tag):
        self.put(0x17F0808, 0xEE)
        self.put(0x17DD89F, 0xEE)
        self.call(0x9A228 - self.delta, stubs={0x2ACB8: zero, 0x2B4E0: zero})
        code = self.get(0x17F0808)
        assert code == {"PAN": 1, "TMP": 2, "BIN": 3, "CAL": 4, "BNW": 5}.get(tag, 0)
        assert self.get(0x17DD89F) == int(code not in (0, 4))
        return code

    def picker(self, tag):
        trace = []
        self.put(SELECTOR, 0)
        for event in (11, 11, 11, 11, 10, 11):
            idx = (len(trace) + 1) % 4 if len(trace) < 4 else (3 if event == 10 else 0)
            active = tag == "SDK"
            label, packets = [], []

            def blank(ptr, y, x, color, _):
                assert (y, x, color) == (23, 156, 0)
                label.append("Auto")
                return 0

            def draw(y, x, color, fmt, n):
                assert (y, x, color) == (23, 156, 0x120) and self.read(fmt, 5) == b"%03d\0"
                label.append(str(n))
                return 0

            def send(ptr, *_):
                packet = self.read(ptr, 8)
                assert packet[:4] == bytes.fromhex("00040a03") and packet[5] >> 6 == idx
                packets.append(packet.hex())
                return 0

            rc = self.call(
                0xA66B4 - self.delta,
                (event,),
                {0x11F94: blank, 0x6A854 if not self.delta else 0x6A6E4: draw, 0x290B8: send},
            )
            assert rc == len(packets) == int(active)
            assert label == ([("Auto", "100", "200", "400")[idx]] if active else [])
            selector = self.get(SELECTOR)
            assert selector == ((0, 5, 2, 4)[idx] if active else 0)
            base = self.call(0x49320)
            assert base == ((100, 100, 200, 400)[idx] if active else 100)
            trace.append(
                dict(
                    event=event,
                    handled=rc,
                    draw=label,
                    selector=selector,
                    base_iso=base,
                    outgoing=packets,
                )
            )
        return trace

    def setup(self, tag, status=0, mode=0, setting=91):
        d = self.delta
        prev = self.get(FLAG)
        self.put(0x17F073E, status, 2)
        self.put(0x17DD7CC, mode, 4)
        self.put(0x17E2008, setting, 4)
        self.put(0x17F07DC, 0)
        self.put(0x17E3100, 7, 4)
        self.put(0x17F07D9, 7)
        self.put(0x17DD8D1, 0)
        writes, packets, refresh = [], [], []

        def output(a, b, *_):
            writes.append([a, b])
            return 0

        def send(ptr, *_):
            n = self.get(ptr, 2)
            assert n in (1, 4, 6)
            packets.append(self.read(ptr, n + 4).hex())
            return 1

        def update(*_):
            refresh.append(True)
            return 0

        stubs = {
            0x9E2C8 - d: zero,
            0x45E54: zero,
            0x2A51C: zero,
            0x8D3B8 - d: zero,
            0x5A920: zero,
            0x5A790: output,
            0x290B8: send,
            0x29368: one,
            0x8ED6C - d: update,
        }
        self.call(0xB18B0 - d, (4,), stubs, stop=0xB3790 - d, frame=112)
        active = tag == "SDK"
        assert self.get(FLAG) == (1 if active else prev) and self.get(0x17F07DC) == 1
        assert self.get(0x17E3100, 4) == self.get(0x17F07D9) == (0 if active else 7)
        assert len(refresh) == int(active)
        value = setting if 56 <= setting <= 120 else 99
        assert writes == ([[0, 20], [0, value]] if active and not status else [])
        assert len(packets) == ((6 if 1 <= mode <= 4 else 2) if active else 0)
        if active:
            assert (packets[0], packets[-1]) == ("0001080483", "0001080480")
        return dict(
            before=prev,
            after=self.get(FLAG),
            common=self.get(0x17F07DC),
            status=status,
            mode=mode,
            setting=setting,
            output=writes,
            packets=packets,
        )


def zero(*_):
    return 0


def one(*_):
    return 1


def classify(t, opcode, extra=0, size=0):
    if (opcode, extra, size) not in (
        (0xC0, 0, 0),
        (0xC0, 1, 0),
        (0xC0, 2, 0),
        (0x12, 0, 0),
        (0x12, 1, 0),
        (0, 0, 0),
        (3, 0, 18),
        (0x25, 0, 8),
    ):
        raise ValueError("Unqualified USB request")
    # Synthetic CBW. End all vendor probes at the classifier return.
    data = bytearray(31)
    data[:8] = b"USBCtest"
    data[8:12] = size.to_bytes(4, "little")
    data[12] = 128 if size else 0
    data[14] = 10 if opcode == 0x25 else 6 if opcode < 0xC0 else 16
    data[15] = opcode
    data[19] = size if opcode == 3 else 0
    data[27] = extra
    rx = []

    def receive(ptr, length, *_):
        assert (ptr, length) == (CBW, 31)
        rx.append(True)
        t.c.mem_write(ptr, bytes(data))
        return 0

    t.put(CLASS, 0xFFFF, 2)
    assert t.call(0x3BD38, (CLASS,), {0x3C57C: receive}) == 0 and len(rx) == 1
    route = t.get(CLASS, 2)
    assert route == int(opcode >> 4 == 12 and (extra == 1 or t.get(FLAG) == 1))
    return route


def storage(t, present=True):
    flag = t.get(FLAG)
    hidden = flag != 0
    t.put(0x17F07E1, 0)
    t.put(0x17F07E2, 0)
    t.put(0x17F07E3, 1)
    t.put(MEDIUM, 1, 4)
    t.put(READY, 1, 4)
    events = []
    replies = []

    def init(media, arg, *_):
        assert (media, arg) == (1, 0)
        events.append("media init")
        return 1 if present else -15

    def read(media, lba, dest, count, _):
        assert (media, lba, dest, count) == (1, 0, 0x1762000, 1)
        events.append("read LBA 0")
        return 1

    def capacity(media, *_):
        assert media == 1
        events.append("capacity")
        return 8192

    def transmit(ptr, size, *_):
        assert size in (8, 18)
        replies.append(t.read(ptr, size).hex())
        return 0

    stubs = {0x1FE6C: init, 0x20098: read, 0x206BC: capacity, 0x3C770: transmit}
    t.call(0x40A40)
    expected = 99 if hidden else 1
    assert (t.get(MEDIUM, 4), t.get(READY, 4)) == (expected, int(not hidden))
    t.call(0x3D0D8, stubs=stubs)
    available = present and not hidden
    assert (t.get(MEDIUM, 4), t.get(READY, 4)) == (expected, int(available))
    assert events == ([] if hidden else ["media init"])
    rows = {}
    for opcode, name, size in [
        (0, "test_unit_ready", 0),
        (3, "request_sense", 18),
        (0x25, "read_capacity", 8),
    ]:
        replies.clear()
        assert classify(t, opcode, size=size) == 0
        rc = t.call(0x3CD08, (CBW, 0x17E3C88), stubs)
        assert t.get(0x17E3C88, 4) == 0x17F1108 and t.read(0x17F110C, 4) == b"test"
        status = t.get(0x17F1114)
        sense = t.read(0x17F1101, 3).hex()
        assert status == int(not available and opcode != 3), (status, sense)
        if opcode == 3:
            assert len(replies) == 1
            reply = bytes.fromhex(replies[0])
            assert (reply[2], reply[12], reply[13]) == ((0, 0, 0) if available else (2, 58, 0))
        else:
            assert sense == ("000000" if available else "023a00")
            assert replies == (["00003fff00000200"] if available and opcode == 0x25 else [])
        assert rc == (0xFFFFFFFE if opcode == 0x25 and not available else 0)
        rows[name] = dict(status=status, sense_after=sense, data=replies.copy(), rc=hex(rc))
    assert events == (
        []
        if hidden
        else ["media init", "read LBA 0", "capacity"]
        if present
        else ["media init"] * 3
    ), events
    t.call(0x40A74, stubs=stubs)
    assert (t.get(MEDIUM, 4), t.get(READY, 4)) == (expected, int(available))
    assert events.count("media init") == (0 if hidden else 2 if present else 4)
    return dict(
        flag=flag,
        simulated_present=present,
        medium=expected,
        ready=t.get(READY, 4),
        calls=events,
        scsi=rows,
    )


def routes(t):
    return {
        f"{op:02x}/{x}": classify(t, op, x)
        for op, x in [(0xC0, 0), (0xC0, 1), (0xC0, 2), (0x12, 0), (0x12, 1)]
    }


def study(fw):
    """Run isolated parser, setup and ordinary USB command paths.

    Synthetic 31-byte requests, init status, LBA 0 acknowledgment and a
    capacity of 8192 units. No USB endpoint, card mount or file transfer.
    """
    records = []
    for tag in ("PAN", "TMP", "BIN", "CAL", "BNW", "POL", "SDK", "XYZ"):
        t = Replay(fw)
        got = t.parse("OLYMPUS " + tag + " ")
        assert got == (tag if tag != "XYZ" else "")
        code = t.decode(got)
        buttons = t.picker(got)
        assert t.get(FLAG) == 0
        setup = t.setup(got)
        records.append(
            dict(
                input=tag,
                parsed=got,
                code=code,
                buttons=buttons,
                setup=setup,
                routes=routes(t.fork()),
                storage=storage(t.fork()),
            )
        )
    sdk = "OLYMPUS SDK "
    pan = "OLYMPUS PAN "
    parsing = []
    for first, second, expected in [
        (sdk, pan, "SDK"),
        (pan, sdk, "PAN"),
        ("OLYMPUS XYZ ", sdk, "SDK"),
        ("OLYMPUS-SDK ", "", "SDK"),
        ("OLYMPUS SDKX", "", ""),
        ("OLYMPUS SDK\0", "", ""),
        ("OLYMPUS sdk ", "", ""),
        ("olympus SDK ", "", ""),
        ("", sdk, "SDK"),
        ("", "", ""),
    ]:
        t = Replay(fw)
        t.c.mem_write(TAG, b"OLD")
        got = t.parse(first, second)
        assert got == expected
        parsing.append([first, second, got])
    t = Replay(fw)
    assert t.parse(sdk) == "SDK"
    extra = [
        t.fork().setup("SDK", status, mode, setting)
        for status, mode, setting in [
            (0, 0, 55),
            (0, 1, 56),
            (0, 2, 120),
            (0, 3, 121),
            (1, 4, 91),
            (1, 5, 91),
        ]
    ]
    before = dict(routes=routes(t), storage=storage(t.fork()))
    assert before["storage"]["ready"] == 1
    assert t.parse(pan, result=1) == "SDK"
    failed = dict(tag="SDK", buttons=t.fork().picker("SDK"), flag=t.get(FLAG))
    t.setup("SDK")
    u = t.fork()
    assert u.parse(pan) == "PAN"
    changed = dict(
        tag="PAN",
        buttons=u.picker("PAN"),
        setup=u.setup("PAN"),
        routes=routes(u.fork()),
        storage=storage(u.fork()),
    )
    assert changed["storage"]["ready"] == 0 and changed["routes"]["c0/0"] == 1
    missing = storage(Replay(fw), present=False)
    assert missing["scsi"] == changed["storage"]["scsi"]
    assert load_firmware(fw.identity()["region"]) == fw
    return dict(
        records=records,
        parsing=parsing,
        extra_setup=extra,
        sdk_before_setup=before,
        failed_read_after_sdk=failed,
        pan_after_sdk_setup=changed,
        absent_control=missing,
    )
