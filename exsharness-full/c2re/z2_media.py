"""Private SX745 FAT16 sector fixture. Only the in-memory dictionary is writable."""

from hashlib import sha256
import struct
import zlib
import unicorn as u
from unicorn import arm_const as a
from . import z2
from .firmware import ROOT


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError(f"Unrecognized Z2 fixture {path}")
    return data


REGIONS = {
    "low": (0, 0x10000),
    "original_payload_span": (0x10000, 0x1F3248),
    "post_stock_gap": (0x1F3248, 0x1F7FFC),
    "update_word": (0x1F7FFC, 0x1F8000),
    "high": (0x1F8000, 0x200000),
}


def verify(image, receipt, fw, trigger):
    if len(image) != 0x200000 or len(receipt) != 512:
        raise ValueError("Wrong TMP or OK length")
    fields = struct.pack("<4s4I", b"Z2NR", 1, len(image), zlib.crc32(image), zlib.crc32(trigger))
    prefix = fields.ljust(508, b"\0")
    if receipt != prefix + struct.pack("<I", zlib.crc32(prefix)):
        raise ValueError("Receipt, trigger or readback CRC mismatch")
    end = 0x10000 + len(fw) - 96
    if end <= 0x1F3248 or end > 0x1F7FFC or image[0x10000:end] != fw[96:]:
        raise ValueError("Readback does not contain this exact V0.1 application")
    regions = dict(REGIONS, extension=(0x1F3248, end), remaining_gap=(end, 0x1F7FFC))
    return dict(
        sha256=sha256(image).hexdigest(),
        crc32=f"{zlib.crc32(image):08x}",
        regions={
            k: dict(start=hex(i), end_exclusive=hex(j), sha256=sha256(image[i:j]).hexdigest())
            for k, (i, j) in regions.items()
        },
    )


TMP, OK = b"Z2NOR001TMP", b"Z2NOR001OK "
R0, SP, LR, PC = a.UC_ARM_REG_R0, a.UC_ARM_REG_SP, a.UC_ARM_REG_LR, a.UC_ARM_REG_PC
STACK = 0x2003F00
FAT, LENGTH, ROOTDIR, FIRST = 1, 32, 65, 97


def entry(name, attr, cluster, length):
    assert len(name) == 11
    return struct.pack("<11sB14xHI", name, attr, cluster, length)


class Media:
    def __init__(self, case, window, trigger=None, spc=8):
        if not __debug__ or u.__version__ != "2.1.4":
            raise RuntimeError("Use assertions and Unicorn 2.1.4")
        if spc not in (2, 4, 8, 16, 32, 64, 128) or len(window) != 0x200000:
            raise ValueError("Unsupported cluster geometry or Z2 window")
        self.window = window
        self.sectors = spc * 8190
        self.protected = set()

        self.case, self.spc = case, spc
        self.blocks = {}
        self.reads = self.writes = self.new_blocks = 0
        self.hit = False
        self.display = []
        self.original = {}
        self.opens = []
        self.events = []
        if case == "factory":
            return
        photo = bytearray(trigger)
        if case == "ordinary":
            del photo[7241:7261]
        if case == "wrong marker":
            photo[7246] ^= 1
        if case == "changed body":
            photo[-22] ^= 1
        root = entry(b"DCIM       ", 16, 2, 0)
        if case != "no photo":
            root += entry(
                b"RENAMED JPG" if case == "renamed" else b"EXSZ2   JPG", 32, 3, len(photo)
            )
        if case == "updater":
            root += entry(b"FIRMWARE   ", 16, 300, 0)
        if case == "secondary":
            root += entry(b"SUB_FIRMHEX", 32, 301, 512)
        if case == "missing DCIM":
            root = root[32:]
        self.blocks[ROOTDIR] = root.ljust(512, b"\0")
        directory = entry(b".          ", 16, 2, 0) + entry(b"..         ", 16, 0, 0)
        directory += entry(b"100KM004   ", 16, 500, 0)
        if case in ("existing tmp", "existing ok"):
            directory += entry(TMP if case.endswith("tmp") else OK, 32, 501, 512)
        if case == "no slots":
            directory += b"".join(
                entry(f"OLD{i:05}BIN".encode(), 32, 520 + i, 512) for i in range(13)
            )
        self.blocks[FIRST] = directory.ljust(512, b"\0")

        fat = bytearray(512 * LENGTH)

        def setfat(k, v):
            struct.pack_into("<H", fat, k * 2, v)

        for k in (0, 1, 2, 500, 501, *range(520, 533)):
            setfat(k, 0xFFFF)
        count = (len(photo) + spc * 512 - 1) // (spc * 512)
        assert count < 490
        for i in range(count):
            setfat(i + 3, i + 4 if i + 1 < count else 0xFFFF)
        for i in range(0, len(photo), 512):
            self.blocks[FIRST + spc + i // 512] = bytes(photo[i : i + 512]).ljust(512, b"\0")
        if case == "full":
            fat[:] = b"\xff" * len(fat)
            for i in range(count - 1):
                setfat(i + 3, i + 4)
        for i in range(LENGTH):
            self.blocks[FAT + i] = self.blocks[FAT + LENGTH + i] = bytes(
                fat[i * 512 : i * 512 + 512]
            )
        if case == "fat mismatch":
            self.blocks[FAT + LENGTH + 4] = b"\xab" * 512
        self.original = self.blocks.copy()
        self.protected = set(range(FIRST + spc, FIRST + (1 + count) * spc))
        for k in (500, 501, *range(520, 533)):
            self.protected.update(range(FIRST + (k - 2) * spc, FIRST + (k - 1) * spc))

    def get(self, lba):
        return self.blocks.get(lba, bytes(512))

    def extract(self, name):
        sector = self.get(FIRST)
        for off in range(0, 512, 32):
            if sector[off : off + 11] != name:
                continue
            k, size = struct.unpack_from("<HI", sector, off + 26)
            result = bytearray()
            visited = set()
            while k < 0xFFF8:
                assert 2 <= k < 8192 and k not in visited
                visited.add(k)
                for i in range(self.spc):
                    result += self.get(FIRST + (k - 2) * self.spc + i)
                k = struct.unpack_from("<H", self.get(FAT + k // 256), (k % 256) * 2)[0]
            assert size <= len(result) and len(result) - size < self.spc * 512
            return bytes(result[:size])

    # GUI replays can instead carry requests down to the single-sector block layer.
    transfer_sites = (0x3CD64, 0x3CE14)

    def transfer(self, cpu, pc, size, user):
        """Drive 11 reached the block interface. Bit 3 signals an injected I/O error."""
        lba, p, n = (cpu.reg_read(R0 + i) for i in range(3))
        if not (1 <= n <= 128 and 0 < lba <= self.sectors - n):
            raise ValueError("Invalid sector range")
        permission = u.UC_PROT_WRITE if pc == 0x3CD64 else u.UC_PROT_READ
        if not any(lo <= p and p + n * 512 <= hi + 1 and perm & permission
                   for lo, hi, perm in cpu.mem_regions()):
            raise ValueError("Sector buffer outside the permitted guest span")
        if pc == 0x3CD64:
            self.reads += n
            block = b"".join(self.get(lba + i) for i in range(n))
            if (
                self.case == "corrupt read"
                and self.new_blocks >= 4096
                and lba > FIRST + 1000
                and not self.hit
            ):
                block = bytes([block[0] ^ 1]) + block[1:]
                self.hit = True
            if self.case == "root error" and lba == ROOTDIR:
                self.hit = True
                return self.respond(cpu, 8)
            if self.case == "read error" and self.new_blocks >= 4096 and lba > FIRST + 1000:
                self.hit = True
                return self.respond(cpu, 8)
            cpu.mem_write(p, block)
        else:
            if self.case == "factory":
                raise ValueError("Read-only factory volume")
            assert not any(i in self.protected for i in range(lba, lba + n))
            assert FAT <= lba and lba + n <= ROOTDIR or lba == FIRST or lba >= FIRST + self.spc
            self.writes += n
            if lba > FIRST:
                if self.case == "receipt error" and self.new_blocks >= 4096:
                    self.hit = True
                    return self.respond(cpu, 8)
                if self.case == "write error" and self.new_blocks >= 512 and not self.hit:
                    self.hit = True
                    return self.respond(cpu, 8)
                self.new_blocks += n
                if self.case == "silent drop" and self.new_blocks == 512:
                    self.hit = True
                    return self.respond(cpu, 0)
            if self.case == "close error" and lba == FIRST and self.new_blocks == 4096:
                self.hit = True
                return self.respond(cpu, 8)
            for i in range(n):
                self.blocks[lba + i] = bytes(cpu.mem_read(p + 512 * i, 512))
        self.respond(cpu, 0)

    def hook(self, cpu, pc, size, user):
        args = [cpu.reg_read(R0 + i) for i in range(4)]
        x, lba, p, n = args
        ret = 0
        if pc in (0x37730, 0x3781C):
            # Leave drive selection, lock state and error translation to SX745.
            return
        if pc == 0x17706C:
            msg = bytes(cpu.mem_read(x, 32)).split(b"\0")[0].decode()
            self.display.append(msg)
        elif pc == 0x41798:
            self.opens.append((bytes(cpu.mem_read(x, 11)).decode(), lba))
            return
        elif pc == 0x171214:
            self.events.append("stock")
            return
        elif pc == 0x1990CC:
            assert x == 0
            ret = 0xFFFFFFFE
        elif pc in (0xE8804, 0x1269DC, 0x126960):
            ret = 0
        elif pc in (0x16018C, 0xDB99C):
            ret = 1
        else:
            assert pc in (0x2591C, 0x173B34, 0x11E978)
        self.respond(cpu, ret)

    @staticmethod
    def respond(cpu, value):
        cpu.reg_write(R0, value)
        cpu.reg_write(PC, cpu.reg_read(LR))

    def machine(self, power):
        self.events, self.opens, self.display = [], [], []
        self.writes = self.reads = 0
        cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_ARM)
        cpu.mem_map(0, 0x200000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        cpu.mem_write(0, self.window)
        for base, length in [(0x1FB0000, 0x54000), (0x11F70000, 0x30000)]:
            cpu.mem_map(base, length, u.UC_PROT_READ | u.UC_PROT_WRITE)

        def put(address, v, n=4):
            cpu.mem_write(address, v.to_bytes(n, "little"))

        for k, v in enumerate([0x11F70000, 0x11F70200, 0x11F70400, 0x11F70600, 0x11F70800]):
            put(0x1FC04B4 + k * 4, v)
        for k, v in enumerate([self.sectors, 0, FAT, FAT + LENGTH, ROOTDIR, FIRST, 32, 0, 0, 11]):
            put(0x1FC04CC + k * 4, v)
        put(0x1FD15AE, self.spc, 2)
        put(0x1FD15B0, LENGTH, 2)
        put(0x1FD3D4C, 12 if self.case == "fat12" else 16, 1)
        put(0x1FD0654, 2026 + (12 << 16) + (29 << 24))
        put(0x1FC214C + 0x38, power)
        for pc in (
            0x37730,
            0x3781C,
            0x17706C,
            0x2591C,
            0x173B34,
            0x11E978,
            0x41798,
            0x171214,
            0x16018C,
            0xDB99C,
            0x1990CC,
            0xE8804,
            0x1269DC,
            0x126960,
        ):
            cpu.hook_add(u.UC_HOOK_CODE, self.hook, begin=pc, end=pc)
        for pc in self.transfer_sites:
            cpu.hook_add(u.UC_HOOK_CODE, self.transfer, begin=pc, end=pc)
        cpu.reg_write(SP, STACK)
        return cpu, put

    def run(self, mode=2, power=90):
        cpu, _ = self.machine(power)
        cpu.reg_write(R0 + 5, mode)
        try:
            z2.run_arm(cpu, 0x160378, 0x1603C4, timeout=12_000_000)
            assert cpu.reg_read(PC) == 0x1603C4 and cpu.reg_read(SP) == STACK
            assert cpu.reg_read(R0 + 5) == mode
            assert self.events == (["stock"] if mode == 2 and power > 5 else [])
        except Exception:
            print(
                self.opens,
                self.display[-6:],
                hex(cpu.reg_read(PC)),
                hex(cpu.reg_read(LR)),
                self.writes,
            )
            raise
        return dict(
            case=self.case,
            spc=self.spc,
            mode=mode,
            power=power,
            opens=self.opens,
            reads=self.reads,
            writes=self.writes,
            display=self.display[1::3],
            stock=self.events,
        )


def parser_test(image, accepted, stock):
    """Run stock detection and parsing. Supply file bytes, stop before handoff."""
    b = z2.Bench(stock)
    c = b.cpu
    stage = 0x1020F80C
    c.mem_map(0x1020F000, 0x1E9000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    dest, src, n = struct.unpack_from("<III", stock, 0x1F2E24 - 0x10000 + 96)
    assert (dest, src, n) == (0x1FD81B0, 0x1F0794, 0x1CF8)
    c.mem_write(dest, stock[src - 0x10000 + 96 : src - 0x10000 + 96 + n + 4])

    def service(cpu, pc, size, user):
        x, y = cpu.reg_read(R0), cpu.reg_read(R0 + 1)
        if pc == 0xE7AEC:
            assert x == stage and y in (96, len(image))
            cpu.mem_write(x, image[:y])
        if pc == 0xEB1E0:
            assert x == 0x2C and bytes(cpu.mem_read(y, 11)) == b"FIRMWAREBIN"
        if pc == 0x1990A0:
            cpu.emu_stop()
            return
        Media.respond(cpu, {0x447F8: len(image), 0xEB1E0: 1, 0xE7AEC: 1}.get(pc, 0))

    for pc in (0xE4260, 0x3EF24, 0xEB1E0, 0x447F8, 0xE7AEC, 0xEBE18, 0x1990A0):
        c.hook_add(u.UC_HOOK_CODE, service, begin=pc, end=pc)
    assert b.run(0x1990CC, r0=0)[0] == 1
    assert bytes(c.mem_read(0x1FD715F, 3)) == b"79\0"
    c.reg_write(R0, 0)
    c.reg_write(SP, STACK)
    c.reg_write(LR, z2.STOP)
    z2.run_arm(c, 0x198E78, z2.STOP, timeout=4_000_000)
    if accepted:
        assert c.reg_read(PC) == 0x1990A0 and c.reg_read(SP) == STACK - 52
        assert [b.get(stage - 12 + i) for i in (0, 4, 8)] == [len(image) - 96, 0x10000, stage + 96]
    else:
        assert (
            c.reg_read(PC) == z2.STOP and c.reg_read(SP) == STACK and c.reg_read(R0) == 0xFFFFFFFF
        )
    return dict(sha256=digest(image), stop=hex(c.reg_read(PC)), accepted=accepted)


def raw_test(image, stock):
    mod = z2.read_image(reference=True)
    # The entire stock span matches tester13 except the independent startup call.
    original = bytearray(image[: len(stock)])
    original[:96] = mod[:96]
    off = 0x1603C0 - 0x10000 + 96
    original[off : off + 4] = stock[off : off + 4]
    assert original == mod
    cases = z2.still(image)
    assert cases == z2.still(mod)
    b = z2.Bench(image)
    actions = []

    def service(cpu, pc, size, user):
        x, y = cpu.reg_read(R0), cpu.reg_read(R0 + 1)
        if pc == 0xEB1E0:
            assert x == y == cpu.reg_read(R0 + 2) == 0
            actions.append("open")
        elif pc == 0xA4E10:
            assert (x, y) == (0, 2)
            return Media.respond(cpu, 0x123400)
        elif pc == 0x42D0C:
            assert y == 0x599000
            actions.append([hex(x), y])
            return Media.respond(cpu, 0)
        elif pc == 0xEBE18:
            assert x == 0
            actions.append("close")
        Media.respond(cpu, 1)

    for pc in (0xEB1E0, 0xA4E10, 0x42D0C, 0xEBE18, 0xDB99C):
        b.cpu.hook_add(u.UC_HOOK_CODE, service, begin=pc, end=pc)
    writes = []
    for row in cases:
        for monitor in (0, 0x123):
            actions.clear()
            b.run(0x152134, r0=row["row"])
            b.put(0x1FBEC4E, row["raw_field"], 2)
            b.put(0x1FBED74, monitor, 2)
            b.put(0x1FC2190, 1)
            b.put(0x1FD0EA8, 0x1000000)
            b.run(0x127280, 0x1272EC)
            b.run(0x128880, 0x12890C if row["flag"] else 0x128940)
            addr = 0x101C8000 if monitor else 0x10000000 + 0x123400 * 4
            assert actions == (["open", [hex(addr), 5869568], "close"] if row["row"] == 2 else [])
            writes.append(dict(**row, monitor=monitor, actions=actions.copy()))
    return writes


def native_raw(media, monitor, fail=False):
    m = media("write error" if fail else "native raw")
    c, put = m.machine(90)
    sample = (ROOT / "Dimage-Z2/research/RAW_MINOLTA_Dimage_Z2.MRW").read_bytes()
    assert digest(sample) == "bdb7c245062a40bf22e9f440a0e190f21a8645eadf68f75e805af54ca26c8d21"
    address = 0x101C8000 if monitor else 0x1048D000
    c.mem_map(address, len(sample), u.UC_PROT_READ)
    c.mem_write(address, sample)

    def query(cpu, pc, size, user):
        assert not monitor and cpu.reg_read(R0) == 0 and cpu.reg_read(R0 + 1) == 2
        Media.respond(cpu, 0x123400)

    c.hook_add(u.UC_HOOK_CODE, query, begin=0xA4E10, end=0xA4E10)
    put(0x1FD15B6, 2, 2)
    put(0x1FD3D4E, 1, 1)
    put(0x1FC2150, 1)
    put(0x1FC2190, 1)
    put(0x1FC2A5C, 40)
    put(0x1FBED74, monitor, 2)
    z2.run_arm(c, 0x127280, 0x1272EC, timeout=500000)
    assert c.reg_read(PC) == 0x1272EC and c.reg_read(SP) == STACK
    end = 0xDAD7C if fail else 0x12890C
    z2.run_arm(c, 0x128880, end, timeout=3_000_000)
    assert c.reg_read(PC) == end
    if fail:
        assert m.hit and c.reg_read(R0) == 0x55 and c.reg_read(LR) == 0xE7C24
        assert c.reg_read(SP) == STACK - 28
        return dict(stop=hex(end), error=0x55, opens=m.opens)
    assert m.opens == [("PICT0041JPG", 2)] * 2 and c.reg_read(SP) == STACK
    assert m.extract(b"PICT0041JPG") == sample
    return dict(
        stop=hex(end),
        monitor=monitor,
        address=hex(address),
        opens=m.opens,
        sectors_written=m.writes,
        bytes=len(sample),
        sha256=digest(sample),
    )


def replay():
    """Reproduce V0.1 playback against synthetic NOR and sector faults."""
    source = z2.HOME / "v01/build"
    IMAGE = checked(source / "EXS-Z2-V0.1.BIN", z2.V01)
    z2.validate(IMAGE)
    PHOTO = checked(
        source / "EXSZ2.JPG", "4b34737ed30427edaf28b57c3495293852ffe11663968ccd3077970b940041f5"
    )
    assert PHOTO[7241:7261] == b"\xff\xef\x00\x12EXS-Z2-NOR-V01!!"
    stock = z2.read_image()
    nor = bytearray((i * 73 ^ i >> 9 ^ i >> 16 ^ 0xAB) & 255 for i in range(0x200000))
    nor[0x10000 : 0x10000 + len(IMAGE) - 96] = IMAGE[96:]
    NOR = bytes(nor)

    def media(case, spc=8):
        return Media(case, NOR, PHOTO, spc)

    corrupt = IMAGE[:-1] + bytes([IMAGE[-1] ^ 1])
    result = dict(
        firmware=digest(IMAGE),
        trigger=digest(PHOTO),
        hardware=False,
        unicorn=u.__version__,
        scope="Synthetic low and high NOR, mounted FAT16, native drive 11 dispatch and host block transfers. No camera I/O.",
        parser=[parser_test(IMAGE, True, stock), parser_test(corrupt, False, stock)],
        raw=raw_test(IMAGE, stock),
        fat_flags=[],
    )
    for flag in (0x7FFF, 0xFFFF):
        m = media(f"FAT[1] = {flag:#x}")
        for sector in (FAT, FAT + LENGTH):
            m.blocks[sector] = struct.pack("<HH", 0xFFF8, flag) + m.blocks[sector][4:]
        row = m.run()
        if flag == 0x7FFF:
            assert row["display"] == ["CHECK CARD"] and not row["writes"]
        else:
            assert m.extract(TMP) == NOR and row["display"][-1] == "NOR SAVED"
            verify(NOR, m.extract(OK), IMAGE, PHOTO)
        result["fat_flags"].append(row)
    result["native_raw"] = [
        native_raw(media, 0),
        native_raw(media, 0x123),
        native_raw(media, 0, True),
    ]
    rows = result["startup"] = []
    for spc in (2, 4, 8, 16, 32, 64, 128):
        m = media("success", spc)
        r = m.run()
        assert r["display"] == ["READ NOR"] * 8 + ["CHECK SD"] * 8 + ["NOR SAVED"]
        assert m.extract(TMP) == NOR
        assert m.get(FIRST)[:96] == m.original[FIRST][:96]
        assert all(m.get(FAT + i) == m.get(FAT + i + LENGTH) for i in range(LENGTH))
        for k in m.protected:
            assert m.get(k) == m.original.get(k, bytes(512))
        receipt = m.extract(OK)
        result["simulated_only"] = verify(NOR, receipt, IMAGE, PHOTO)
        for img, rc in [
            (NOR[:-1], receipt),
            (NOR[1:] + b"A", receipt),
            (NOR, receipt[:-1]),
            (NOR, bytes(512)),
        ]:
            try:
                verify(img, rc, IMAGE, PHOTO)
            except ValueError:
                continue
            raise AssertionError("Invalid pair accepted")
        rows.append(r)
        m.case = "repeat"
        r = m.run()
        assert not r["writes"] and not r["display"]
        rows.append(r)
    for case in (
        "no photo",
        "ordinary",
        "renamed",
        "wrong marker",
        "changed body",
        "updater",
        "secondary",
        "missing DCIM",
        "existing tmp",
        "existing ok",
        "full",
        "no slots",
        "fat mismatch",
        "fat12",
        "root error",
        "review",
        "other startup",
        "low power",
    ):
        m = media(case)
        r = m.run(
            mode={"review": 0, "other startup": 1}.get(case, 2),
            power=5 if case == "low power" else 90,
        )
        assert not r["writes"] and m.original == m.blocks and "NOR SAVED" not in r["display"]
        if case == "root error":
            assert m.hit
        rows.append(r)
    for case, message in [
        ("write error", "WRITE ERROR"),
        ("receipt error", "NO RECEIPT"),
        ("corrupt read", "CHECK FAILED"),
        ("close error", "WRITE ERROR"),
        ("silent drop", "CHECK FAILED"),
        ("read error", "CHECK FAILED"),
    ]:
        m = media(case)
        r = m.run()
        assert m.hit and r["display"][-1] == message
        assert not any(
            m.get(FIRST)[i : i + 11] == OK
            and m.get(FIRST)[i + 28 : i + 32] == struct.pack("<I", 512)
            for i in range(0, 512, 32)
        )
        rows.append(r)
    return result
