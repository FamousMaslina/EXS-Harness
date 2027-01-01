"""Private SX745 V1.1 menu, overlay and battery replays with injected controller replies.

No filesystem output. Each guest owns a disposable sector dictionary. The original
OSD drawing and page copies execute in ARM, with explicit clear and submit services.
"""

import struct
import zlib
import unicorn as u
from . import z2, z2_media as m
from .firmware import ROOT
from .z2_media import FAT, LENGTH, ROOTDIR, FIRST, entry, SP, PC, LR, R0, STACK

UI, AE, STATE = 0x1FC214C, 0x1FC07D0, 0x1FD81A4
STOP = 0x1FFFF0
LIGHT = 0x1FD470B
# V1.1 z2.elf symbols. Older applications exercise fixed stock sites only.
SYMBOLS = {"exs_raw": 0x1F4DD8, "fixed_gain": 0x1F6468, "select_ae": 0x1F63F4, "tag_iso": 0x1F66FC}


class Inputs:
    def __init__(self):
        self.core = m.checked(
            ROOT / "fw/z2/CORE.BIN",
            "b9964a22d59fdbac9dc0527517d62547e2797c8658210d14aa625369d57ab433",
        )
        self.profile = self.core[6656 : 6656 + 994]
        assert zlib.crc32(self.profile) == 0x4BCC2AF8
        self.camera = m.checked(
            z2.ROOT / "fw/z2/readback.bin",
            "8f4248e60c82ed7cecf87087080e512eae02dbd4612c69c5c853a761fffc78cd",
        )
        self.fw = m.checked(z2.HOME / "v11/build/EXS-Z2-V1.1.BIN", z2.V11)
        self.first = m.checked(z2.HOME / "v10/build/EXS-Z2-V1.0.BIN", z2.V10)
        self.previous = m.checked(z2.HOME / "v10-b3/build/EXS-Z2-V1.0-B3.BIN", z2.V10_B3)
        self.rom = self.window(self.fw)

    def window(self, image):
        z2.validate(image)
        return self.camera[:65536] + image[96:].ljust(0x1E7FFC, b"\xff") + self.camera[0x1F7FFC:]


def config(slot):
    body = struct.pack("<4sII9B", b"Z2P1", slot, 0, 0, 0, 0, 0, 0, 1, 13, 1, 0).ljust(508, b"\0")
    return body + struct.pack("<I", zlib.crc32(body))


def align(s):
    return s.ljust(512, b"\0")


def mutate(s, i):
    b = bytearray(s)
    b[i] ^= 1
    return bytes(b)


class Card(m.Media):
    # Execute through 0x3b104 to the aligned one-sector I/O boundary below.
    transfer_sites = ()
    instructions = 1500000

    def __init__(self, inputs, spc=8, image=None):
        self.inputs = inputs
        core = inputs.core
        if image is None:
            image = inputs.rom
        super().__init__("gui", image, b"", spc)
        self.events = []
        self.io = []
        self.rtc = -1
        self.drop = False
        self.config = [FIRST + 4 * spc, FIRST + 5 * spc]
        self.blocks[ROOTDIR] = align(
            entry(b"EXSPARK    ", 16, 3, 0)
            + entry(b"Z2PREF0 CFG", 32, 6, 512)
            + entry(b"Z2PREF1 CFG", 32, 7, 512)
        )
        self.blocks[FIRST + spc] = align(entry(b"CORE       ", 16, 4, 0))
        self.blocks[FIRST + 2 * spc] = align(entry(b"CORE    BIN", 32, 10, len(core)))
        for i, k in enumerate(self.config):
            self.blocks[k] = config(i)
        clusters = list(range(10, 10 + 2 * ((len(core) + 512 * spc - 1) // (512 * spc)), 2))
        fat = bytearray(self.blocks[FAT])
        for i in [3, 4, 6, 7]:
            struct.pack_into("<H", fat, i * 2, 65535)
        self.map = []
        for i, c in enumerate(clusters):
            struct.pack_into("<H", fat, c * 2, clusters[i + 1] if i + 1 < len(clusters) else 65535)
            for k in range(spc):
                off = (i * spc + k) * 512
                l = FIRST + (c - 2) * spc + k
                self.blocks[l] = align(core[off : off + 512])
                self.map.append(l)
        self.blocks[FAT] = self.blocks[FAT + LENGTH] = bytes(fat)
        self.boot()

    def hook(self, cpu, pc, size, user):
        if pc == 0x15BD0:
            assert cpu.reg_read(R0) == 0x20
            return self.respond(cpu, 0x1234)
        if pc in (0x37730, 0x3781C):
            return  # Execute the native drive switch.
        if pc in (0x39928, 0x39D2C):
            write = pc == 0x39D2C
            op, count, lba, p = struct.unpack("<B3xIII", cpu.mem_read(0x1FC0D68, 16))
            assert op == (0x30 if write else 0x20) and count == 1 and 0 < lba < self.sectors
            assert p == 0x10000000 + self.mem(STATE) + 1088 and p % 32 == 0
            self.io.append((write, lba))
            if write:
                assert lba in self.config
                self.writes += 1
                if not self.drop:
                    self.blocks[lba] = bytes(cpu.mem_read(p, 512))
            else:
                self.reads += 1
                cpu.mem_write(p, self.get(lba))
            return self.respond(cpu, 0)
        elif pc == 0xCB530:
            return self.respond(cpu, self.rtc & 0xFFFFFFFF)
        elif pc in (0x16CD34, 0x16BD74, 0x16DAF0, 0x140D30, 0x11A20C):
            self.events.append([pc, cpu.reg_read(R0)])
            return self.respond(cpu, 0)
        elif pc == 0x173B34:
            self.display.clear()
        elif pc == 0x17706C:
            assert cpu.reg_read(R0 + 1) < 200 and cpu.reg_read(R0 + 2) < 320
        else:
            assert pc == 0x2591C, hex(pc)
        super().hook(cpu, pc, size, user)

    def boot(self):
        self.c, self.put = self.machine(90)
        self.c.mem_map(0x10000000, 0x19000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for pc in (
            0x15BD0,
            0xCB530,
            0x16CD34,
            0x16BD74,
            0x16DAF0,
            0x140D30,
            0x11A20C,
            0x39928,
            0x39D2C,
        ):
            self.c.hook_add(u.UC_HOOK_CODE, self.hook, begin=pc, end=pc)
        self.c.mem_write(0x1FD81B0, self.window[0x1F0794 : 0x1F0794 + 0x1CFC])
        self.c.mem_write(0x1FBE380, self.window[0x1F8000:0x1F8ED0])
        self.put(0x1FD81C8, 0x1FBD26C)
        self.put(UI + 0x40, 1)
        self.put(UI + 0x60, 1)
        self.put(0x1FC3099, 8, 1)
        self.put(LIGHT, 1, 1)
        self.put(AE + 0x214, 2)
        self.c.mem_map(0x11FDA000, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.c.mem_map(0xF00E1000, 4096, u.UC_PROT_READ)
        self.put(0xF00E1000, 0)  # active-low card present at 3CBC0
        self.put(0x1FD22D6, 512, 2)
        self.put(0x1FD45ED, 0x40, 1)
        drive = self.run(0xEC250)
        assert drive == 11 and self.run(0x37730, 1, 1, 0x11F19000, 1) == 0xFFFFFFFD
        assert self.run(0x3781C, 1, 1, 0x11F19000, 1) == 0xFFFFFFFD
        self.put(0x1FC04F0, drive)
        assert self.run(0x10CB4) == 0
        assert self.mem(0x1FD734C) == 0x1FDAEB0

    def mem(self, p, n=4):
        return int.from_bytes(self.c.mem_read(p, n), "little")

    def run(self, start, *args, end=STOP, regs=None, sp=STACK - 4, delta=0):
        c = self.c
        for i in range(13):
            c.reg_write(R0 + i, args[i] if i < len(args) else 0)
        for i, n in (regs or {}).items():
            c.reg_write(R0 + i, n)
        c.reg_write(SP, sp)
        c.reg_write(LR, STOP)
        if isinstance(start, str):
            start = SYMBOLS[start]
        try:
            # A prior full routine can cover a later interior stop address.
            z2.run_arm(c, start, end, timeout=3000000, count=self.instructions)
            assert c.reg_read(PC) == end and c.reg_read(SP) == sp - delta, (
                hex(c.reg_read(PC)),
                hex(c.reg_read(SP)),
            )
        except Exception:
            print(
                "ARM",
                hex(start),
                hex(c.reg_read(PC)),
                hex(c.reg_read(LR)),
                self.io[-5:],
                self.display[-6:],
            )
            raise
        return c.reg_read(R0)

    def site(self, pc, *args, **kwargs):
        return self.run(pc, *args, end=pc + 4, **kwargs)

    def live_tick(self):
        assert self.run(0x10D7CC, end=0x10D7D4) == 0x1234

    def key(self, key):
        pc = {0xE: 0xDE230, 0xC: 0xDE218, 7: 0xDE248}[key >> 4]
        self.site(pc, key & 15)

    def init(self):
        self.site(0x14DC0C)
        s = self.mem(STATE)
        assert (
            s
            and self.mem(s + 38, 1) == 1
            and bytes(self.c.mem_read(s + 48, len(self.inputs.profile))) == self.inputs.profile
        )
        return s


def gui(inputs):
    ok, up, down, left, right, menu, flash = 0xE2, 0x7A, 0x7B, 0xE3, 0xE4, 0xE1, 0xC9
    screens = {}
    x = Card(inputs)
    s = x.init()
    assert x.run("exs_raw") == 0 and not x.writes
    x.key(flash)
    assert x.events == [[0x16BD74, 9]]
    x.key(ok)
    screens["features"] = x.display.copy()
    assert x.display[0] == "EXS  FEATURES" and "JPG" in x.display[1], x.display
    for i in range(1, 3):
        x.key(ok)
        assert x.run("exs_raw") == i and x.display[-1] == "SAVED", x.display
    for k in (down, ok, down, ok, right):
        x.key(k)
    screens["image"] = x.display.copy()
    assert "IMAGE" in x.display[0]
    for k in (down, ok, down, ok, down, ok):
        x.key(k)
    assert bytes(x.c.mem_read(s + 28, 7)) == bytes([2, 1, 1, 0, 1, 2, 2])
    for name in ["display", "status", "help"]:
        x.key(right)
        assert name.upper() in x.display[0]
        screens[name] = x.display.copy()
    x.key(left)
    x.key(up)
    x.key(ok)
    assert x.events[-1] == [0x140D30, 1]
    assert x.writes == 7
    x.boot()
    assert x.site(0x14DC0C) == 0
    s = x.init()
    assert x.run("exs_raw") == 2 and x.writes == 0
    x.rtc = 123
    assert x.site(0x160EB8) == 123
    x.put(0x1FD7207, 1, 1)
    x.run(0x16F084, end=0x16F0E0)
    assert not x.mem(0x1FD7207, 1)
    for kind in (4, 28):
        x.put(UI + 0x60, kind)
        x.put(0x1FD7207, 1, 1)
        x.run(0x16F084, end=0x16F0E0)
        assert x.mem(0x1FD7207, 1) == 1 and x.mem(UI + 0x60) == kind
    x.put(UI + 0x60, 1)
    x.put(0x1FD7207, 0, 1)
    x.key(flash)
    assert "IMAGE" in x.display[0]
    x.key(ok)
    x.key(menu)
    assert x.mem(s + 31, 1) == 1
    x.blocks[x.config[0]] = mutate(x.blocks[x.config[0]], 28)
    x.boot()
    s = x.init()
    assert x.mem(s + 31, 1) == 0 and not x.writes
    x.drop = True
    x.key(ok)
    x.key(ok)
    assert x.display[-1] == "SAVE FAILED"
    x.key(menu)
    for addr, n, v in [
        (LIGHT, 1, 0),
        (UI + 0x60, 4, 2),
        (UI + 0x60, 4, 4),
        (0x1FD4A3F, 1, 1),
        (0x1FC2A64, 4, 1),
        (0x1FD4762, 1, 1),
        (0x1FD476C, 1, 1),
        (0x1FC3099, 1, 1),
        (0x1FC30CB, 1, 1),
    ]:
        old = x.mem(addr, n)
        x.put(addr, v, n)
        x.events.clear()
        x.key(ok)
        assert x.events == [[0x16CD34, 2]]
        x.put(addr, old, n)
    for spc in (2, 4, 8, 16, 32, 64, 128):
        y = Card(inputs, spc)
        y.init()
        y.key(ok)
        y.key(ok)
        assert y.writes == 1 and y.display[-1] == "SAVED"
    failures = []
    for case in (
        "no card",
        "FAT12",
        "profile crc",
        "header crc",
        "duplicate",
        "secondary updater",
        "bad link",
        "no pool",
        "no config",
        "changed slot",
    ):
        z = Card(inputs)
        if case == "no card":
            z.put(UI + 0x40, 0)
        if case == "FAT12":
            z.put(0x1FD3D4C, 12, 1)
        if case == "profile crc":
            z.blocks[z.map[13]] = mutate(z.blocks[z.map[13]], 24)
        if case == "header crc":
            z.blocks[z.map[0]] = mutate(z.blocks[z.map[0]], 10)
        if case == "duplicate":
            z.blocks[ROOTDIR] = align(z.blocks[ROOTDIR][:96] + z.blocks[ROOTDIR][:32])
        if case == "secondary updater":
            z.blocks[ROOTDIR] = align(z.blocks[ROOTDIR][:96] + entry(b"SUB_FIRMHEX", 32, 51, 32))
        if case == "bad link":
            z.blocks[FAT] = mutate(z.blocks[FAT], 20)
        if case == "no pool":
            z.put(0x1FD7354, 0)
        if case == "no config":
            z.blocks[ROOTDIR] = align(z.blocks[ROOTDIR][:32])
        assert z.site(0x14DC0C) == 0xFFFFFFFF
        z.key(ok)
        if case in ("no config", "changed slot"):
            if case == "changed slot":
                z.blocks[z.config[1]] = bytes(512)
            z.key(ok)
            assert z.display[-1] == ("SESSION ONLY" if case == "no config" else "SAVE FAILED")
        else:
            assert z.events == [[0x16CD34, 2]] and not z.display, case
        assert z.writes == 0
        failures.append(case)
    for marker in (0x7FFF, 0xFFFF):
        z = Card(inputs)
        # Archived 32 MB FAT16 geometry. The fixture keeps a zero partition offset.
        original = z.blocks.copy()
        z.blocks = {i + 1: original[i] for i in range(1, 32)}
        z.blocks.update({i: original[i] for i in range(33, 64)})
        z.blocks.update({i - 1: v for i, v in original.items() if i >= 65})
        z.config = [i - 1 for i in z.config]
        for i in (2, 33):
            z.blocks[i] = struct.pack("<HH", 0xFFF8, marker) + z.blocks[i][4:]
        z.put(0x1FC04CC, 96 + 7821 * 8)
        z.put(0x1FD15B0, 31, 2)
        z.put(0x1FC04D4, 2)
        z.put(0x1FC04DC, 64)
        z.put(0x1FC04E0, 96)
        z.site(0x14DC0C)
        z.key(ok)
        z.key(ok)
        if marker == 0x7FFF:
            assert not z.display and not z.writes
            failures.append("dirty FAT16")
        else:
            assert z.writes == 1 and z.display[-1] == "SAVED"
    z = Card(inputs)
    z.init()
    z.put(0x1FD3D4F, 255, 1)
    z.key(ok)
    z.key(ok)
    assert z.display[-1] == "SAVE FAILED" and not z.writes
    failures.append("locked SD")
    return dict(
        screens=screens,
        refusals=failures,
        geometries=8,
        stock_events=9,
        drive=11,
        drive_1_status=-3,
    )


FRONT, BACK, LENGTH_OSD = 0x10000800, 0x1000D800, 384 * 240 // 2
OK, MENU, FLASH = 0xE2, 0xE1, 0xC9


class Screen(Card):
    # Includes the original decompression and 4-bit raster loops for all
    # seven lines, plus both full-page copies. Still require exact PC and SP.
    instructions = 3000000

    def boot(self):
        super().boot()
        self.c.mem_map(0x11E5D000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.c.hook_add(u.UC_HOOK_CODE, self.hook, begin=0x29590, end=0x29590)
        self.c.hook_add(u.UC_HOOK_CODE, self.hook, begin=0x258F4, end=0x258F4)
        self.run(0x2947C)
        assert (self.mem(0x1FD83F0), self.mem(0x1FD83F4)) == (14, 15)
        self.copies = []
        self.clear_count = 0
        self.s = self.init()

    def hook(self, cpu, pc, size, user):
        args = [cpu.reg_read(R0 + i) for i in range(3)]
        if pc == 0x2591C:
            self.copies.append(args[0])
            return
        if pc == 0x173B34:
            assert args[0] == 1
            self.display.clear()
            return
        if pc == 0x17706C:
            self.display.append(bytes(cpu.mem_read(args[0], 32)).split(b"\0")[0].decode("ascii"))
            return
        if pc == 0x29590:
            assert args == [(BACK - 0x10000000) // 4, LENGTH_OSD // 4, 0], args
            self.clear_count += 1
            cpu.mem_write(BACK, bytes(LENGTH_OSD))
            return self.respond(cpu, 0)
        if pc == 0x258F4:
            assert args[0] == 1
            return self.respond(cpu, 0)
        super().hook(cpu, pc, size, user)

    def opened(self):
        return self.mem(self.s + 40, 1)

    def image(self):
        return bytes(self.c.mem_read(FRONT, LENGTH_OSD))

    def tick(self, n=1):
        for i in range(n):
            self.site(0x118A28)
            assert self.events.pop()[0] == 0x11A20C

    def snapshot(self, name, background=True, overlay=False):
        page = self.image()
        assert self.mem(0x1FD83D5, 1) == 0 and self.copies[-2:] == [1, 0]
        assert page == bytes(self.c.mem_read(BACK, LENGTH_OSD))
        pixels = bytes(v for n in page for v in (n & 15, n >> 4))
        ink = 1 if background else 2
        assert set(pixels) <= {0, 1, 2, 4, 5} and pixels.count(ink) > 200
        if overlay:
            assert pixels.count(1) > 200 and pixels.count(2) > 1000
            for y in range(240):
                row = pixels[y * 384 : (y + 1) * 384]
                if 47 <= y < 71:
                    assert not any(row[:68] + row[250:]) and 0 not in row[68:250]
                else:
                    assert not any(row)
        elif background:
            for y in range(240):
                row = pixels[y * 384 : (y + 1) * 384]
                if 19 <= y < 217:
                    assert not any(row[:18] + row[298:]) and 0 not in row[18:298], y
                else:
                    assert not any(row), y
            assert pixels.count(4) == 3 * (21 if self.display[0] == "EXS  DISPLAY" else 24)
        else:
            assert pixels.count(0) > 80000

        # Export the guest's own OSD pixels. Index zero is transparent.
        def chunk(tag, body):
            return (
                struct.pack(">I", len(body))
                + tag
                + body
                + struct.pack(">I", zlib.crc32(tag + body))
            )

        palette = bytes(
            v for n in range(16) for v in self.window[0x1ED328 + 4 * n : 0x1ED32B + 4 * n]
        )
        rows = b"".join(b"\0" + pixels[y * 384 : (y + 1) * 384] for y in range(240))
        png = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 384, 240, 8, 3, 0, 0, 0))
            + chunk(b"PLTE", palette)
            + chunk(b"tRNS", b"\0")
            + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b"")
        )
        return dict(page=m.digest(page), ink=pixels.count(ink), png=m.digest(png))


def dispatch(rom):
    # Check stock instructions, independently of our symbol names.
    def word(pc):
        return struct.unpack_from("<I", rom, pc)[0]

    def branch(pc):
        instruction = word(pc)
        assert instruction >> 24 == 0xEB
        return pc + 8 + (((instruction & 0xFFFFFF) ^ 0x800000) - 0x800000) * 4

    result = {}
    for event, table, handler, site, action in [
        (OK, 0x16CE18, 0x16D024, 0x16D0D0, 25),
        (0xEA, 0x16CE18, 0x16D6A8, 0x16D7BC, 26),
        (0x77, 0x16DC24, 0x16E224, 0x16E22C, 27),
    ]:
        assert word(table + 4 * (event & 15)) == handler
        assert word(site - 4) == 0xE3A00000 + action and branch(site) == 0x1482C8
        addr = word(0x148310 + 4 * action)
        assert addr == [0x149D10, 0x14A218, 0x14A560][action - 25]
        result[hex(event)] = [hex(handler), hex(addr)]
    assert word(0x149E18) == 0xE3A020E2 and word(0x14A220) == word(0x14A568) == 0xE35000E2
    return result


def meter(inputs):
    # No calls at 118A28. Exercise the live task's AE return and event
    # release, including native 171820 and the complete guest OSD renderer.
    x = Screen(inputs)

    def publish():
        x.put(0x1FD4A31, 0, 1)
        assert x.run(0x10D7AC, end=0x10D7D4) == 0x1234

    for off, value in [(0x214, 1), (0x208, 1), (0x238, 10000), (0x15C, 1), (0x23C, 5)]:
        x.put(AE + off, value)
    x.put(AE + 0x16A, 28, 2)
    x.put(x.s + 31, 10, 1)
    x.put(0x1FC0638, 0x2345)
    x.put(0x1FC06D0, 100)
    x.put(AE + 0x58, 67000)
    x.run(0x960B8)
    publish()
    assert x.display[-1] == "M +0.0EV ISO 400", x.display
    result = {"center": x.snapshot("meter", overlay=True)}
    for _ in range(80):
        publish()
    assert x.copies == [1, 0]
    pages = {x.image()}
    for n, label in [(33500, "+1.0"), (134000, "-1.0"), (268000, "-2.0")]:
        x.site(0x9AA6C, n, 100, 0x2345, 0x2345)
        publish()
        assert x.display[-1] == f"M {label}EV ISO 400", x.display
        pages.add(x.image())
    assert len(pages) == 4
    page = x.image()
    x.c.mem_write(FRONT, bytes(LENGTH_OSD))
    publish()
    assert x.image() == page
    x.key(OK)
    menu = x.image()
    publish()
    assert x.image() == menu
    x.key(MENU)
    assert x.image() == page
    x.put(AE + 8, 1, 1)
    publish()
    assert x.display[-1] == "M --.-EV ISO 400"
    x.put(AE + 8, 0, 1)
    x.put(x.s + 35, 0, 1)
    publish()
    assert x.display[-1] == "ISO 400"
    x.put(x.s + 31, 0, 1)
    publish()
    assert not any(x.image())
    x.put(x.s + 35, 1, 1)
    x.put(x.s + 20, 0)
    x.put(AE + 0x70, 20000)
    publish()
    assert x.display[-1].strip() == "M -1.0EV"
    x.put(AE + 0x214, 2)
    publish()
    assert not any(x.image())
    x.put(AE + 0x214, 1)
    for off, val in ((0x1FD4A39, 1), (0x1FC2A64, 1), (UI + 0x60, 4), (UI + 0x60, 28)):
        saved = x.mem(off, 1)
        x.put(off, val, 1)
        publish()
        assert not any(x.image())
        x.put(off, saved, 1)
    return dict(result, labels=x.display[-6:], idle=80, redraws=0, distinct_readings=len(pages))


def menu(inputs):
    result = dict(
        firmware=m.digest(inputs.fw),
        parent=m.digest(inputs.first),
        core=m.digest(inputs.core),
        hardware=False,
        actions=dispatch(inputs.rom),
        before={},
        screens={},
    )
    for event in (0xEA, 0x77):
        old = Screen(inputs, image=inputs.window(inputs.first))
        old.key(OK)
        assert old.opened() == 1
        original = old.image()
        result["before"]["screen"] = old.snapshot("original", False)
        old.key(event)
        assert not old.opened() and not any(old.image()) and not old.writes
        assert old.events[0] == [0x140D30, 1]
        result["before"][hex(event)] = "closed"
        x = Screen(inputs)
        x.key(OK)
        assert x.opened() == 1
        baseline = x.image()

        def glyphs(buf, index):
            return bytes(v == index for b in buf for v in (b & 15, b >> 4))

        # B3 inserts RAW EXIF before CLOSE. Header and first three rows stay put.
        assert glyphs(original, 2)[: 127 * 384] == glyphs(baseline, 1)[: 127 * 384]
        assert "RAW EXIF" in x.display[4] and "OFF" in x.display[4]
        x.key(event)
        x.tick(40)
        assert not x.events and not x.writes and x.opened() == 1
        assert x.image() == baseline and x.copies == [1, 0]
        x.key(OK)
        x.key(event)
        assert x.opened() == 1 and x.run("exs_raw") == 1 and x.writes == 1
        assert x.display[-1] == "SAVED" and x.events == []
        x.key(MENU)
        assert not x.opened() and x.events == [[0x140D30, 1]] and not any(x.image())
        x.boot()
        assert x.run("exs_raw") == 1
    x = Screen(inputs)
    x.key(OK)
    screens = result["screens"]
    screens["features"] = x.snapshot("features")
    for code in (0x77, 0xEA, 0x77, 0xEA, 0x79, 0x7C, 0xC5, 0xC6):
        x.key(code)
    assert x.opened() == 1 and x.events == [] and not x.writes and x.copies == [1, 0]
    x.key(0x7B)
    x.key(0x7C)
    screens["selected"] = x.snapshot("selected")
    assert x.mem(x.s + 42, 1) == 1 and x.opened()
    x.key(0x7A)
    x.key(0x79)
    assert x.image() == baseline
    for name in ("image", "display", "status", "help"):
        x.key(0xE4)
        x.key(0xC6)
        screens[name] = x.snapshot(name)
        assert name.upper() in x.display[0]
        if name == "status":
            assert any("V1.1" in v for v in x.display)
    x.key(0xE3)
    x.key(0xC5)
    assert "STATUS" in x.display[0]
    page = x.image()
    copies = len(x.copies)
    x.tick(160)
    assert x.image() == page and len(x.copies) == copies
    # Inject a cleared visible OSD while still in live view. A single
    # presentation recovers the open tab without touching the SD card.
    x.c.mem_write(FRONT, bytes(LENGTH_OSD))
    x.tick(3)
    assert x.image() == page and len(x.copies) == copies + 2 and x.opened() and not x.writes
    x.key(0x7A)
    x.key(OK)
    assert not x.opened() and not any(x.image())
    for addr, size, value in [
        (LIGHT, 1, 0),
        (UI + 0x60, 4, 2),
        (0x1FD476C, 1, 1),
        (0x1FD4A39, 1, 1),
        (0x1FD4A3F, 1, 1),
        (0x1FD4762, 1, 1),
    ]:
        x.key(OK)
        assert x.opened()
        saved = x.mem(addr, size)
        x.put(addr, value, size)
        x.c.mem_write(FRONT, bytes(LENGTH_OSD))
        x.tick()
        assert not x.opened() and not any(x.image())
        x.put(addr, saved, size)
    x.key(OK)
    x.key(0xC1)
    assert x.events[-1] == [0x16BD74, 1] and not x.opened()
    result.update(
        meter=meter(inputs),
        idle_ticks=160,
        idle_repaints=0,
        clear_recovery=1,
        priority_exits=6,
        glyph_mask="identical header and first three rows",
        companion_events=["0xea", "0x77"],
    )
    return result


RIGHT, DOWN = 0xE4, 0x7B
SWITCH = 0x1FC30CB


def press(x, *keys):
    for k in keys:
        x.key(k)


def show(x, expected):
    x.live_tick()
    assert x.display[-1].strip() == expected, x.display
    page = x.image()
    pixels = bytes(v for b in page for v in (b & 15, b >> 4))
    for y in range(240):
        row = pixels[y * 384 : (y + 1) * 384]
        if 47 <= y < 71:
            assert 1 not in row[:18] + row[300:]
            assert 2 in row and row.index(2) >= 18
            assert row.strip(b"\0").strip(b"\2").count(0) == 0
            assert row.strip(b"\0")[0] == row.strip(b"\0")[-1] == 2
        else:
            assert not any(row)
    copies = len(x.copies)
    x.live_tick()
    assert len(x.copies) == copies
    return m.digest(page)


def native_af(x):
    # Leave the stock acceptance gates, error processing and flags intact.
    # Substitute only the range result, search geometry and motor functions.
    target = 222

    def reply(cpu, pc, size, user):
        if pc == 0x9C368:
            x.put(cpu.reg_read(R0), target)
            x.put(cpu.reg_read(R0 + 1), 3000)
        m.Media.respond(cpu, 0)

    for pc in (0x9C368, 0x63628, 0x48F14, 0x4A210, 0x49A14):
        x.c.hook_add(u.UC_HOOK_CODE, reply, begin=pc, end=pc)
    for off in (2, 0x43, 0x281):
        x.put(AE + off, 0, 1)
    x.put(AE + 0x24C, 0)
    x.put(0x1FC0784, 0)
    x.run(0x63D28, end=0x63D4C)
    pages = {"unknown": show(x, "AF --")}
    x.put(0x1FC0784, 0x40)
    pages["scan"] = show(x, "AF SCAN")
    assert x.run(0x63798) == 1
    assert x.mem(AE + 0x48) == 1 and x.mem(AE + 0x20) == 3000
    pages["accepted"] = show(x, "AF HYB")
    x.run(0x63D28, end=0x63D4C)
    target = 0xFFFFFFFF
    assert x.run(0x63798) == 0 and x.mem(AE + 0x20) == target
    pages["rejected"] = show(x, "AF VIDEO")
    x.put(0x1FD4605, 1, 1)
    x.put(0x1FD7FB8, 0)
    target = 222
    assert x.run(0x63880) == 1 and x.mem(AE + 0x48) == 0x90
    pages["late"] = show(x, "AF RETRY")
    assert len(set(pages.values())) == 5
    x.put(AE + 0x48, 0x800)
    assert show(x, "AF --") == pages["unknown"]
    return pages


def overlays(inputs):
    # Save real B3 preferences, then boot the V1.1 guest on those sectors.
    old = Screen(inputs, image=inputs.window(inputs.previous))
    old.put(old.s + 31, 10, 1)
    press(old, OK, DOWN, DOWN, DOWN, OK, MENU)
    assert old.writes == 1
    x = Screen(inputs)
    x.blocks = old.blocks.copy()
    x.boot()
    x.put(SWITCH, 2, 1)
    assert x.mem(x.s + 2112, 1) == 1 and x.mem(x.s + 31, 1) == 10
    show(x, "ISO 400")
    press(x, OK, RIGHT, RIGHT)
    assert "ISO OSD" in x.display[2] and x.display[2].endswith("ON")
    assert "AF OSD" in x.display[3] and x.display[3].endswith("OFF")
    press(x, DOWN, OK, MENU)
    assert not any(x.image()) and x.run("fixed_gain", 5) == 670
    x.put(AE + 0x214, 1)
    x.put(AE + 0x238, 10000)
    x.put(AE + 0x70, 20000)
    show(x, "M -1.0EV")
    press(x, OK, RIGHT, RIGHT, DOWN, DOWN, OK, MENU)
    assert x.writes == 2
    x.boot()
    assert x.mem(x.s + 2112, 3) == 0x010101
    assert x.run("select_ae", 3) == 5 and x.run("tag_iso", 0) == 400
    pages = native_af(x)
    assert not x.writes
    x.put(AE + 0x48, 0x90)
    x.put(AE + 0x214, 1)
    x.put(AE + 0x238, 10000)
    x.put(AE + 0x70, 20000)
    press(x, OK, RIGHT, RIGHT, DOWN, OK, MENU)
    show(x, "M -1.0EV ISO 400 AF RETRY")
    x.snapshot("af-retry", background=False)
    x.put(AE + 0x48, 1)
    show(x, "M -1.0EV ISO 400 AF HYB")
    x.snapshot("af-hybrid", background=False)
    x.put(AE + 0x48, 0)
    x.put(AE + 0x20, 0xFFFFFFFF)
    show(x, "M -1.0EV ISO 400 AF VIDEO")
    x.snapshot("af-video", background=False)
    press(x, OK, RIGHT, RIGHT, DOWN, DOWN, OK, MENU)
    show(x, "M -1.0EV ISO 400")
    x.boot()
    assert x.mem(x.s + 2112, 3) == 1
    return dict(
        pages=pages,
        b3_reload=True,
        restored=True,
        firmware=m.digest(inputs.fw),
        core=m.digest(inputs.core),
        hardware=False,
    )


def decode(inputs, image):
    x = Card(inputs, image=image)

    def controller(cpu, pc, size, user):
        buf = cpu.reg_read(R0)
        assert bytes(cpu.mem_read(buf, 4)) == b"\x00\x00\x04\x00"
        if code < 0:
            return m.Media.respond(cpu, 0xFFFFFFFF)
        x.put(buf + 3, code, 1)
        return m.Media.respond(cpu, 0)

    x.c.hook_add(u.UC_HOOK_CODE, controller, begin=0xCB038, end=0xCB038)
    rows = []
    for code in range(256):
        assert x.run(0xCBC64) == code
        level, special, flag = x.mem(UI + 0x38), x.mem(UI + 0x3C), x.mem(UI + 0x84, 1)
        assert level == (100, 80, 65, 50, 25, 5, 2, 100)[code & 7]
        assert special == int(code & 7 == 7) and flag == (code >> 3) & 1
        if code < 8:
            rows.append(dict(code=code, level=level, special=special))
    code = -1
    assert x.run(0xCBC64) == 0xFFFFFFFF
    assert x.mem(UI + 0x38) == 100 and x.mem(UI + 0x3C) == 1
    return rows


def battery_overlay(inputs):
    x = Screen(inputs)
    press(x, OK, RIGHT, RIGHT, DOWN, DOWN, DOWN)
    assert x.display[4].startswith("> BAT LEVEL") and x.display[4].endswith("OFF")
    press(x, OK)
    assert x.display[4].endswith("ON") and x.display[-1] == "SAVED"
    x.snapshot("bat-setting")
    press(x, DOWN, DOWN)
    assert x.display[6].startswith("> CLOSE")
    x.snapshot("display-close")
    press(x, OK)
    assert not x.opened() and x.writes == 1
    x.boot()
    assert x.mem(x.s + 2120, 1) == 1
    show(x, "BAT --")
    calls = []

    def controller(cpu, pc, size, user):
        buf = cpu.reg_read(R0)
        assert bytes(cpu.mem_read(buf, 4)) == b"\x00\x00\x04\x00"
        calls.append(code)
        x.put(buf + 3, code, 1)
        return m.Media.respond(cpu, 0)

    x.c.hook_add(u.UC_HOOK_CODE, controller, begin=0xCB038, end=0xCB038)
    pages = {}
    for code, label in enumerate(("100", "80", "65", "50", "25", "5", "2", "--")):
        x.put(SWITCH, 2 if code % 2 else 0, 1)
        assert x.run(0xCBC64) == code
        pages[label] = show(x, "BAT " + label)
        if code == 2:
            x.snapshot("bat-only", background=False)
    assert len(set(pages.values())) == 8
    x.put(UI + 0x3C, 0)
    x.put(UI + 0x38, 99)
    show(x, "BAT --")
    x.put(UI + 0x38, 100)
    x.put(AE + 0x214, 1)
    x.put(AE + 0x238, 10000)
    x.put(AE + 0x70, 20000)
    x.put(AE + 0x48, 0x90)
    press(x, OK, RIGHT, RIGHT, DOWN, DOWN, OK, MENU)
    show(x, "M -1.0EV AF RETRY BAT 100")
    x.put(x.s + 31, 10, 1)
    show(x, "M-1.0 ISO400 RETRY BAT100")
    x.snapshot("bat-all", background=False)
    x.put(UI + 0x38, 50)
    x.put(AE + 0x48, 1)
    x.put(AE + 0x44, 1)
    show(x, "M-1.0 ISO400 HYB BAT50")
    x.snapshot("bat-hybrid", background=False)
    page = x.image()
    x.put(0x1FD4A39, 1, 1)
    x.put(UI + 0x38, 5)
    x.live_tick()
    assert x.image() == page
    x.put(0x1FD4A39, 0, 1)
    show(x, "M-1.0 ISO400 HYB BAT5")
    press(x, OK, RIGHT, RIGHT, DOWN, DOWN, DOWN, OK, MENU)
    show(x, "M -1.0EV ISO 400 AF HYB")
    assert calls == list(range(8)) and x.writes == 2
    x.boot()
    assert x.mem(x.s + 2120, 1) == 0 and x.mem(x.s + 2114, 1) == 1
    return dict(
        pages=pages,
        extra_controller_reads=0,
        persisted=True,
        both_displays=True,
        combined=True,
        warning_priority=True,
    )


def replay():
    inputs = Inputs()
    rows = decode(inputs, inputs.window(z2.read_image()))
    assert decode(inputs, inputs.rom) == rows
    battery = dict(
        rows=rows,
        replies=256,
        failure_keeps_previous=True,
        overlay=battery_overlay(inputs),
        firmware=m.digest(inputs.fw),
        core=m.digest(inputs.core),
        hardware=False,
    )
    return dict(gui=gui(inputs), menu=menu(inputs), overlay=overlays(inputs), battery=battery)
