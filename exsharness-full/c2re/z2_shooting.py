"""Private V1.0 SX745 shooting volume. External frames stay read-only."""

from dataclasses import dataclass
import unicorn as u
from . import z2
from .z2_media import FAT, FIRST, LENGTH, LR, PC, R0, ROOTDIR, SP, Media, checked, digest, entry

COUNTER, FLAG, STATE, STACK = 0x1FC2A5C, 0x1FD71AA, 0x2010000, 0x200EF04
JPEG_BUFFER = 0x11000000
RAW_ENTRY, PAIR_ENTRY = 0x1F4C78, 0x1F4C74


@dataclass(frozen=True)
class Inputs:
    window: bytes
    mosaic: bytes
    jpeg: bytes


class ShootingMedia(Media):
    def __init__(self, case, inputs, counter):
        self.inputs = inputs
        super().__init__(case, inputs.window, b"", spc=8)
        # Media.extract reads cluster 2. Make that the real 100KM004
        # folder, with parent DCIM in cluster 3 and a valid root link.
        self.blocks[ROOTDIR] = entry(b"DCIM       ", 16, 3, 0).ljust(512, b"\0")
        self.blocks[FIRST + self.spc] = (
            entry(b".          ", 16, 3, 0)
            + entry(b"..         ", 16, 0, 0)
            + entry(b"100KM004   ", 16, 2, 0)
        ).ljust(512, b"\0")
        self.protected.update(range(FIRST + self.spc, FIRST + 2 * self.spc))
        for i in [FAT, FAT + LENGTH]:
            self.blocks[i] = self.blocks[i][:6] + b"\xff\xff" + self.blocks[i][8:]
        directory = entry(b".          ", 16, 2, 0) + entry(b"..         ", 16, 3, 0)
        if counter:
            directory += entry(f"PICT{counter:04d}JPG".encode(), 32, 501, 512)
        self.blocks[FIRST] = directory.ljust(512, b"\0")

    def hook(self, cpu, pc, size, user):
        if pc == 0xE8804:
            return  # Keep native folder selection, unlike the playback fixture.
        if pc in (0x37730, 0x3781C):
            address, count = cpu.reg_read(R0 + 2), cpu.reg_read(R0 + 3)
            end = address + count * 512
            scratch = 0x11F70000 <= address and end <= 0x11F70A00
            mosaic = self.source <= address and end <= self.source + len(self.inputs.mosaic)
            encoded = JPEG_BUFFER <= address and end <= JPEG_BUFFER + len(self.inputs.jpeg)
            assert scratch or pc == 0x3781C and (mosaic or encoded), (hex(address), count)
        return super().hook(cpu, pc, size, user)


class Replay:
    def __init__(self, inputs, case="no photo", monitor=0, counter=0):
        self.inputs = inputs
        self.m = ShootingMedia(case, inputs, counter)
        self.c, self.put = self.m.machine(90)
        c, put = self.c, self.put
        self.state = STATE
        self.control = []
        c.mem_map(0x2004000, 0xD000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        c.mem_map(0x11FA0000, 0x4000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        c.mem_map(0x20000000, 0x1000, u.UC_PROT_WRITE)
        c.mem_map(z2.STOP, 0x1000, u.UC_PROT_EXEC)
        c.reg_write(SP, STACK)
        address = 0x101C8000 if monitor else 0x1048D000
        self.m.source = address
        for addr, data in [(address, inputs.mosaic), (JPEG_BUFFER, inputs.jpeg)]:
            c.mem_map(addr, (len(data) + 4095) & -4096, u.UC_PROT_READ)
            c.mem_write(addr, data)
        put(0x1FD15B6, 2, 2)
        put(0x1FD3D4E, 2, 1)
        put(0x1FD3D50, 0x0101, 2)
        put(0x1FC2190, 1)
        put(0x1FC218C, 1)
        put(0x1FD7195, 1, 1)
        put(COUNTER, counter)
        put(0x1FBED74, monitor, 2)
        put(0x1FD061C, 1)
        put(0x1FD0620, 1)
        put(0x1FD0614, int(counter != 0))
        put(0x1FD4A0E, 1, 1)
        put(0x1FD0E7C, 100)
        c.mem_write(0x1FC2194, b"100KM004   \x00")
        put(0x1FC3DD8, JPEG_BUFFER)
        put(0x1FC40F8, len(self.inputs.jpeg))
        put(0x1FC4418, 1, 1)
        put(0x1FD7201, 0x26, 1)
        put(0x1FC30A5, 0, 1)
        put(0x1FC3099, 0, 1)
        put(0x1FC30CB, 0, 1)
        put(0x1FD81A4, 0)

        def boundary(cpu, access, addr, n, value, user):
            if 0x20000000 <= addr < 0x20001000:
                assert (cpu.reg_read(PC), access, addr, n, value) == (
                    0x1289B0,
                    u.UC_MEM_WRITE,
                    0x20000000,
                    4,
                    1,
                )
            elif 0x1FD81A4 <= addr < 0x1FD81A8:
                assert access == u.UC_MEM_READ and addr == 0x1FD81A4 and n == 4
            else:
                assert self.state and (
                    addr - STATE in (0, 4)
                    and n == 4
                    or access == u.UC_MEM_READ
                    and addr - STATE in (28, 38)
                    and n == 1
                )

        for start, end in [(0x20000000, 0x20000FFF), (0x1FD81A4, 0x1FD81A7), (STATE, STATE + 4095)]:
            c.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, boundary, begin=start, end=end)

        def capture(cpu, pc, size, user):
            if pc in (RAW_ENTRY, PAIR_ENTRY):
                assert cpu.reg_read(SP) % 8 == 0
                return
            if pc == 0xA4E10:
                assert not monitor and cpu.reg_read(R0) == 0 and cpu.reg_read(R0 + 1) == 2
                return Media.respond(cpu, 0x123400)
            self.control.append(hex(pc))
            if pc in (0xCB038, 0x180458, 0x49680, 0x141CDC):
                return Media.respond(cpu, 0)
            if pc == 0xDAD7C:
                cpu.emu_stop()

        for pc in (
            RAW_ENTRY,
            PAIR_ENTRY,
            0xA4E10,
            0x124CCC,
            0xCB3FC,
            0xCB038,
            0x180458,
            0x49680,
            0x141CDC,
            0x14F4A4,
            0x112D2C,
            0x89F1C,
            0x15189C,
            0xDAD7C,
            0x125144,
            0xE6630,
            0x128ADC,
            0x12D784,
            0x1289B8,
            0x128D9C,
        ):
            c.hook_add(u.UC_HOOK_CODE, capture, begin=pc, end=pc)

    def get(self, addr, n=4):
        return int.from_bytes(self.c.mem_read(addr, n), "little")

    def run(self, start, end=z2.STOP, *, error=None):
        c = self.c
        c.reg_write(LR, z2.STOP)
        sp = c.reg_read(SP)
        try:
            z2.run_arm(c, start, end, timeout=4_000_000)
        except u.UcError:
            print("fault", hex(c.reg_read(PC)), hex(c.reg_read(LR)), self.m.opens, self.control)
            raise
        if error is not None:
            assert c.reg_read(PC) == 0xDAD7C and c.reg_read(R0) == error, (
                hex(c.reg_read(PC)),
                hex(c.reg_read(R0)),
                self.m.opens,
            )
        else:
            assert c.reg_read(PC) == end and c.reg_read(SP) == sp, (
                hex(c.reg_read(PC)),
                hex(c.reg_read(R0)),
                self.m.opens,
                self.control,
            )

    def quality(self, row, mode, service=0):
        # Integrated build uses actual runtime.h State accessors on a
        # synthetic, already-loaded Core.
        self.put(0x1FD81A4, self.state)
        if self.state:
            self.put(self.state + 28, mode, 1)
            self.put(self.state + 38, 1, 1)
        self.c.reg_write(R0, row)
        self.run(0x152134)
        assert self.get(0x1FC2150) == (3, 2, 1)[row]
        self.put(0x1FBEC4E, service, 2)
        self.run(0x127280, 0x1272EC)
        assert self.get(FLAG, 1) == int(service == 0x123)

    def jpeg(self):
        # Enter the native synchronous save fragment at the call to
        # 10DFC4. The buffer and descriptor stand in for the encoder.
        self.c.reg_write(R0 + 5, 1)
        self.run(0x112798, 0x112830)

    def shot(self, row, mode):
        start = len(self.m.opens)
        before = self.get(COUNTER)
        previous_count = self.get(0x1FD0614)
        self.control.clear()
        self.put(0x1FC4418, 1, 1)
        self.put(0x1FC30A5, 0, 1)
        self.quality(row, mode)
        end = 0x128DD0 if mode == 1 else 0x1289B8
        self.run(0x128880, end)
        assert self.get(FLAG, 1) == (0, 2, 3)[mode]
        assert self.get(0x1FC2150) == (3, 2, 1)[row]
        assert self.get(STATE) == (before + 1 if mode == 2 else 0)
        assert self.get(COUNTER) == before + int(mode != 0)
        assert self.get(0x1FD0614) == previous_count
        stem = f"PICT{before + 1:04d}"
        expected = []
        if mode:
            assert self.m.extract((stem + "RAW").encode()) == self.inputs.mosaic
            expected += [(stem + "RAW", 2)] * 2
        if mode == 1:
            assert "0x12d784" in self.control and self.get(0x1FC30A5, 1) == 0x26
            assert "0x128d9c" in self.control and self.c.reg_read(R0) == 1
            assert self.get(0x1FC2A64) == 0 and self.get(0x1FD4A40, 1) == 1
            assert self.m.extract((stem + "JPG").encode()) is None
        else:
            self.jpeg()
            assert self.m.extract((stem + "JPG").encode()) == self.inputs.jpeg
            expected.append((stem + "JPG", 2))
        assert self.get(STATE) == 0 and self.m.opens[start:] == expected
        assert self.get(COUNTER) == before + 1 == self.get(0x1FC0D9C)
        assert self.get(0x1FD0610) == self.get(0x1FD0614) == previous_count + int(mode != 1)
        assert self.control.count("0x125144") == int(mode != 1)
        assert all(self.m.get(FAT + i) == self.m.get(FAT + LENGTH + i) for i in range(LENGTH))
        return dict(
            quality=("Fine", "Standard", "Economy")[row],
            output=("JPEG", "RAW", "RAW+JPEG")[mode],
            monitor=self.get(0x1FBED74, 2),
            capture_stop=hex(end),
            jpeg_stop=None if mode == 1 else "0x112830",
            opens=expected,
            next_number=before + 2,
            playable=self.get(0x1FD0610),
        )


def controls(inputs):
    results = []
    for label, field, value, width, mode in [
        ("off", COUNTER, 0, 4, 0),
        ("invalid mode", COUNTER, 0, 4, 3),
        ("invalid quality", 0x1FC2150, 0, 4, 1),
        ("tiff", 0x1FC2150, 4, 4, 2),
        ("non-single 3", 0x1FC21E0, 3, 1, 1),
        ("non-single 6", 0x1FC21E0, 6, 1, 2),
        ("at root", 0x1FD3D4E, 0, 1, 2),
        ("at DCIM", 0x1FD3D4E, 1, 1, 2),
        ("no directory cluster", 0x1FD15B6, 0, 2, 2),
        ("no cluster size", 0x1FD15AE, 0, 2, 2),
        ("card unavailable", 0x1FC2190, 0, 4, 1),
        ("rollover", COUNTER, 9999, 4, 2),
    ]:
        r = Replay(inputs)
        r.quality(0, mode)
        r.put(field, value, width)
        r.put(STATE, 99)
        r.run(0x128880, 0x128940)
        assert r.get(STATE) == r.get(FLAG, 1) == r.m.writes == 0 and not r.m.opens
        results.append(dict(case=label, stop="0x128940", writes=0))

    r = Replay(inputs)
    r.state = 0
    r.quality(2, 0)
    r.run(0x128880, 0x128940)
    assert not r.m.opens
    results.append(dict(case="no Core", stop="0x128940"))
    r.quality(2, 2, service=0x123)
    r.run(0x128880, 0x1289B8)
    assert r.get(FLAG, 1) == 1 and r.m.extract(b"PICT0001JPG") == inputs.mosaic
    results.append(dict(case="stock service flag", opens=list(r.m.opens)))

    for label, field, value in [
        ("inactive state", STATE + 38, 0),
        ("odd selector", 0x1FC3099, 1),
        ("high selector", 0x1FC3099, 20),
        ("non-still mode", 0x1FC30CB, 1),
    ]:
        r = Replay(inputs)
        r.quality(0, 2)
        r.put(field, value, 1)
        r.run(0x128880, 0x128940)
        assert r.get(FLAG, 1) == r.m.writes == 0 and not r.m.opens
        results.append(dict(case=label, stop="0x128940", writes=0))

    for case in ("write error", "full"):
        r = Replay(inputs, case)
        r.quality(2, 2)
        r.run(0x128880, 0x1289B8, error=0x55)
        if case == "full":
            assert not r.m.opens and r.m.writes == 0
        else:
            assert r.m.hit and r.c.reg_read(LR) == 0xE7C24
        assert r.get(STATE) == 0
        results.append(dict(case=case, stop="0xdad7c", error="0x55", writes=r.m.writes))

    r = Replay(inputs)
    r.shot(1, 1)
    previous = r.m.blocks.copy()
    r.quality(0, 2)
    r.put(COUNTER, 0)
    r.run(0x128880, 0x1289B8, error=0x24)
    assert r.m.blocks == previous and r.m.extract(b"PICT0001RAW") == inputs.mosaic
    results.append(dict(case="RAW name occupied", stop="0xdad7c", error="0x24"))

    r = Replay(inputs)
    r.quality(0, 2)
    r.run(0x128880, 0x1289B8)
    r.m.case = "write error"
    r.c.reg_write(R0 + 5, 1)
    r.run(0x112798, 0x112830, error=0x55)
    assert r.m.hit and r.get(STATE) == 0 and r.m.extract(b"PICT0001RAW") == inputs.mosaic
    results.append(dict(case="JPEG write failure, RAW retained", stop="0xdad7c", error="0x55"))

    r = Replay(inputs)
    r.quality(0, 2)
    r.run(0x128880, 0x1289B8)
    assert r.get(STATE) == 1
    r.put(0x1FC2A64, 1)
    r.quality(0, 1)
    before = r.m.writes
    r.run(0x128880, 0x128940)
    assert r.get(STATE) == 1 and not r.get(FLAG, 1) and r.m.writes == before
    r.jpeg()
    assert not r.get(STATE) and r.m.extract(b"PICT0001JPG") == inputs.jpeg
    results.append(dict(case="earlier JPEG pending", stop="0x112830", opened=r.m.opens))

    for label, field, value, expected in [
        ("alternate JPEG writer", COUNTER, 41, "PICT0041JPG"),
        ("prior counter", COUNTER, 40, "PICT0041JPG"),
        ("counter advanced", COUNTER, 42, "PICT0043JPG"),
        ("different folder reservation", STATE + 4, 17, "PICT0042JPG"),
        ("consumed reservation", STATE, 0, "PICT0042JPG"),
    ]:
        r = Replay(inputs, counter=40)
        r.quality(1, 2)
        r.run(0x128880, 0x1289B8)
        r.put(field, value)
        r.run(0x10E60C, 0x10E61C)
        assert r.m.opens[-1] == (expected, 2) and r.get(STATE) == 0
        results.append(dict(case=label, stop="0x10e61c", opened=expected))
    return results


def rescan(inputs, mode):
    first = Replay(inputs)
    original = first.shot(1, mode)
    fresh = Replay(inputs)
    fresh.m.blocks = first.m.blocks.copy()
    fresh.c.reg_write(R0, 1)
    fresh.run(0xE8D3C)
    assert fresh.get(0x1FD15B6, 2) == 2 and fresh.get(0x1FD3D4E, 1) == 2
    assert fresh.get(COUNTER) == 1
    assert fresh.get(0x1FD0614) == fresh.get(0x1FD0610) == int(mode != 1)
    second = fresh.shot(2, 2)
    if mode:
        assert fresh.m.extract(b"PICT0001RAW") == inputs.mosaic
    if mode != 1:
        assert fresh.m.extract(b"PICT0001JPG") == inputs.jpeg
    return dict(first=original, fresh_directory_scan=second)


def replay():
    """Run integrated capture, error and rescan cases with a fresh virtual card per case."""
    image = checked(z2.HOME / "v10/build/EXS-Z2-V1.0.BIN", z2.V10)
    z2.validate(image)
    z2.read_image()
    capture = z2.ROOT / "fw/z2/frames"
    inputs = Inputs(
        bytes(65536) + image[96:].ljust(0x1F0000, b"\xff"),
        checked(
            capture / "PICT0001.JPG",
            "366c98de22dd55947c6832e6f5324cf21f4b138f0830be45f9a650229a3c3216",
        ),
        checked(
            capture / "PICT0002.JPG",
            "39c9d85027adab1e494513e8501a45571e48ae3ba40815352a456c401c28d0d1",
        ),
    )
    shots = [
        Replay(inputs, monitor=m, counter=40).shot(row, mode)
        for row in range(3)
        for mode in range(3)
        for m in ((0, 0x123) if mode else (0,))
    ]
    r = Replay(inputs)
    sequence = [r.shot(row, mode) for row, mode in ((2, 1), (0, 1), (1, 2), (2, 0), (0, 2))]
    for n in (1, 2, 3, 5):
        assert r.m.extract(f"PICT{n:04d}RAW".encode()) == inputs.mosaic
    for n in (3, 4, 5):
        assert r.m.extract(f"PICT{n:04d}JPG".encode()) == inputs.jpeg
    cases = controls(inputs)
    rescans = [rescan(inputs, mode) for mode in range(3)]
    return dict(
        unicorn=u.__version__,
        firmware_sha256=digest(image),
        stock=z2.STOCK,
        raw_sha256=digest(inputs.mosaic),
        jpeg_sha256=digest(inputs.jpeg),
        fixture="Injected V0.1 files and synthetic settings. No hardware.",
        accessors="native",
        shots=shots,
        sequence=sequence,
        controls=cases,
        rescans=rescans,
    )
