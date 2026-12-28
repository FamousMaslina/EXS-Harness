"""Synthetic C-720UZ lens messages, software counts and preview geometry."""

import struct
from . import c720 as cam, st20
from .c720_1030 import Installed

B, G = cam.BOOT, 0xC00C3000
W, WORK = cam.STACK, cam.STACK - 0x2000
POS, ZOOM, TRACK = 0xC00C50A0, 0xC011E4C0, 0xC011E5A0


def finish(cpu, value=0):
    cpu.pc, cpu.a = cpu.bus.access(0, cpu.w), value
    return True


def preview(ratio):
    """Host descriptor arithmetic, derived from the stock crop controls."""
    if type(ratio) is not int or ratio not in (100, 150, 200, 300):
        raise ValueError("Unverified preview ratio")
    w, h = 32000 // ratio, (24300 // ratio) & ~1
    window = (
        [339, 254, 4, 2]
        if ratio == 100
        else [w + 12, h + 10, (329 - w) // 2 + 4, (248 - h) // 2 + 2]
    )
    return dict(
        percent=ratio, window=window, output=[630, 420], stride=640, tag_8372=100, synthetic=True
    )


def _signed_count(n):
    return type(n) is int and -32768 <= n <= 32767


class Focus:
    """Independent requests at each selected reference, never a motor model."""

    def __init__(self, calibration, image=None):
        self.references = tuple(calibration)
        if len(self.references) != 46 or not all(map(_signed_count, self.references)):
            raise ValueError("Supply 46 synthetic signed 16-bit references")
        self.image = image or Installed()

    def move(self, zoom, opcode, amount, direction=0, failed_wait=False):
        if (
            type(zoom) is not int
            or not 1 <= zoom <= 46
            or opcode not in (6, 7)
            or direction not in (0, 1)
            or not _signed_count(amount)
            or (opcode == 7 and amount < 0)
        ):
            raise ValueError("Unsupported zoom or movement")
        initial = self.references[zoom - 1]
        delta = amount - initial if opcode == 6 else (amount if direction else -amount)
        target = initial + delta
        if not _signed_count(target) or abs(delta) > 32767:
            raise ValueError("Movement would overflow the signed position or displacement")
        expected_op = opcode
        flags = (4 if opcode == 6 else 0) | (direction << 6)
        bus = self.image.bus()

        def get(a, n=4):
            return bus.access(0, a, n)

        def put(a, v, n=4):
            bus.access(0, a, n, v)

        def call(offset, *args):
            return cam.call(bus, B + offset, (G, *args), limit=3000, seconds=1).a

        def descriptor(cpu):
            assert cpu.a == G
            return struct.unpack("<III", bus.read(get(cpu.w + 12), 12))

        LENS, REPLY = get(B + 0x5E504), get(B + 0x22F14)
        assert LENS == get(B + 0x210B8) == 0x22D28E45
        put(ZOOM, zoom)
        call(0x60090, initial & 0xFFFFFFFF)
        assert st20.signed(call(0x600A0)) == initial
        bus.put(TRACK, bytes([0x5A]) * 92)
        packets, replies, drives, waits, clean, refresh = [], [], [], [], [], []

        def idle(c):
            assert c.b == REPLY
            return finish(c)

        def send(c):
            p, n, timeout = descriptor(c)
            assert (c.b, n, timeout) == (LENS, 16, 600)
            request = bus.read(p, n)
            reply, token, selector, arg = struct.unpack("<4I", request)
            assert (reply, token, selector) == (REPLY, 0xCAFEBABE, 3)
            assert struct.unpack("<BBh", bus.read(arg, 4)) == (
                expected_op,
                (flags >> 6) & 1,
                amount,
            )
            packets.append(request)

            def receive(w):
                ptr, size, tm = descriptor(w)
                assert (w.b, size, tm) == (LENS, 16, 0xFFFFFFFF)
                bus.put(ptr, request)
                return finish(w)

            def respond(w):
                ptr, size, tm = descriptor(w)
                assert (w.b, size, tm) == (REPLY, 12, 0xFFFFFFFF)
                data = bus.read(ptr, size)
                assert get(ptr, 2) == 0 and struct.unpack_from("<II", data, 4) == (token, arg)
                replies.append(data)
                return finish(w)

            def drive(w):
                assert w.a == G
                cmd = get(w.b + 8, 1)
                drives.append([cmd, get(w.b + 9, 1), get(w.b + 12, 2)] if cmd == 4 else [cmd])
                return finish(w)

            def wait(w):
                assert w.b == get(B + 0x5EDD8)
                waits.append(len(drives))
                return finish(w, 0xFFFFFFFF if failed_wait else 0)

            def cleanup(w):
                clean.append(w.b)
                return finish(w)

            def tracking(w):
                refresh.append(st20.signed(get(POS, 2), 16))
                return finish(w)

            def skip_driver_parameters(w):
                # Private calibration tags 0x40b1..0x4101 and driver setup are
                # outside the movement arithmetic. Resume at command 1.
                assert get(w.w + 24) == abs(delta)
                w.pc = B + 0x5ED5F
                return True

            put(WORK + 4 * 4, B + 0x5E504)
            put(WORK + 18 * 4, G)
            worker = st20.CPU(bus, B + 0x5E45F, WORK)
            worker.run(
                B + 0x5E501,
                200000,
                3,
                {
                    B + 0xA508C: receive,
                    B + 0xA50A0: respond,
                    B + 0x5ECC2: skip_driver_parameters,
                    B + 0x5E040: drive,
                    B + 0xA5468: wait,
                    B + 0x5E02C: cleanup,
                    B + 0x94104: tracking,
                },
            )
            assert worker.w == WORK
            return finish(c)

        def read(c):
            p, n, timeout = descriptor(c)
            assert (c.b, n, timeout) == (REPLY, 12, 720) and len(replies) == 1
            bus.put(p, replies[0])
            return finish(c)

        put(W, st20.RETURN)
        put(W + 12, amount & 0xFFFFFFFF)
        result = st20.CPU(bus, B + 0x20FD8, W, G, flags)
        result.run(
            B + 0x21056, 250000, 4, {B + 0xA50C4: idle, B + 0xA50A0: send, B + 0xA508C: read}
        )
        assert result.w == W - 128 and get(result.w + 20) == 0x2001
        assert st20.signed(get(result.w + 28), 16) == st20.signed(call(0x600A0)) == target, (
            zoom,
            flags,
            amount,
            initial,
            target,
            get(result.w + 28),
            get(POS, 2),
            drives,
            refresh,
        )
        assert len(packets) == len(replies) == 1
        if delta:
            assert drives == [[1], [4, int(delta > 0), abs(delta)], [8]]
            assert waits == [1, 2, 3] and clean == [0] and refresh == [target]

        else:
            assert not any([drives, waits, clean, refresh]) and bus.read(TRACK, 92) == b"\x5a" * 92
        return dict(
            zoom=zoom,
            opcode=expected_op,
            delta=delta,
            drive=drives,
            wait_return=(-1 if failed_wait else 0) if waits else None,
            reported_delta=st20.signed(get(POS, 2), 16) - initial,
            tracking_refreshes=len(refresh),
            completion_confirmed=False,
            physical_movement=False,
            synthetic=True,
            substitutions=[
                "queue service",
                "driver parameters and commands",
                "wait status",
                "tracking callback only",
            ],
        )
