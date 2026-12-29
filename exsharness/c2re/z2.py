"""DiMAGE Z2 SX745. Bounded ARM application fragments on synthetic RAM."""

from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

import unicorn as u
from unicorn import arm_const as arm
from .firmware import HEADER, ROOT

HOME = ROOT / "DIMAGE-Z2"
STOCK = "a9af26e5e70f9c1ccf86136de4423b3d159a8fa609e6e0780c8e69042125c9c2"
TESTER = "c76bef27691b07843e78c6a29fcffdd2609be41930032b5fa6a422db5be78648"
V01 = "46eb05093cda3acc85998852ae9cc5b943bcb49eef1ef35e93cb7e862f634774"
NAMES = {STOCK: "stock", TESTER: "tester13", V01: "EXS-Z2 V0.1"}
BASE = 0x10000
HEADER_SIZE = 96


def validate(image):
    digest = sha256(image).hexdigest()
    header = HEADER.fullmatch(image[:HEADER_SIZE])
    if not header or digest not in NAMES:
        raise ValueError(f"Unknown SX745 container {digest}")
    length, model, version, dvr, total = header.groups()
    if (
        (model, version, dvr) != (b"SX745", b"v745-79", b"79")
        or int(length) != len(image) - HEADER_SIZE
        or sum(image[HEADER_SIZE:]) != int(total)
    ):
        raise ValueError("Invalid SX745 header, extent or payload checksum")
    return digest


def read_image(path=None, *, reference=False):
    if path is not None:
        path = Path(path)
        if path.stat().st_size not in (1979048, 1983076):
            raise ValueError("Unsupported Z2 container length")
        image = path.read_bytes()
        validate(image)
        return image
    archive, member, expected = (
        ("research/tester13-z2.zip", "FIRMWARE.BIN", TESTER)
        if reference
        else ("Z2V102.EXE", "z2v102/firmware/firmware.bin", STOCK)
    )
    with ZipFile(HOME / archive) as source:
        if source.getinfo(member).file_size != 1979048:
            raise ValueError("Unexpected Z2 archive member length")
        image = source.read(member)
    if validate(image) != expected:
        raise ValueError("Wrong firmware for the selected Z2 archive")
    return image


def application(path=None, *, execute=False):
    image = read_image(path)
    digest = validate(image)
    result = dict(
        camera="DiMAGE Z2",
        model="SX745",
        version="v745-79",
        variant=NAMES[digest],
        sha256=digest,
        base=BASE,
        header_bytes=HEADER_SIZE,
        payload_bytes=len(image) - HEADER_SIZE,
        hardware=False,
        cpu="ARM little endian",
    )
    if execute:
        result.update(
            still=still(image),
            unicorn=u.__version__,
            scope="Isolated ARM blocks with synthetic settings and stack. No sensor or encoder.",
        )
        if digest == STOCK:
            result.update(
                movie=[movie(image, i, fast) for i in range(4) for fast in (0, 1)],
                selector_fps_interval=intervals(image),
            )
    return result


CFG, ACTIVE, DESC, SP, STOP = 0x1FC3094, 0x1FC214C, 0x2000100, 0x2003F00, 0x2100000


class Bench:
    def __init__(self, image):
        if not __debug__ or u.__version__ != "2.1.4":
            raise RuntimeError("Use assertions and the reviewed Unicorn 2.1.4 backend")
        self.digest = validate(image)
        cpu = self.cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_ARM)
        cpu.mem_map(
            BASE, (len(image) - HEADER_SIZE + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC
        )
        cpu.mem_write(0x10000, image[96:])
        for base, size in [(0x1FB0000, 0x30000), (0x2000000, 0x4000)]:
            cpu.mem_map(base, size, u.UC_PROT_READ | u.UC_PROT_WRITE)
        cpu.mem_map(STOP, 4096, u.UC_PROT_EXEC | u.UC_PROT_READ)
        cpu.mem_write(STOP, bytes.fromhex("feffffea"))

    def put(self, addr, value, n=4):
        self.cpu.mem_write(addr, value.to_bytes(n, "little"))

    def get(self, addr, n=4):
        return int.from_bytes(self.cpu.mem_read(addr, n), "little")

    def run(self, start, end=STOP, stack_delta=0, **regs):
        cpu = self.cpu
        for i in range(13):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, regs.get(f"r{i}", 0))
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.emu_start(start, end, timeout=250000, count=2000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == end, hex(start)
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP - stack_delta
        return [cpu.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(13)]


def still(image):
    rows = []
    b = Bench(image)
    for row in range(4):
        b.run(0x152134, r0=row)
        quality = b.get(ACTIVE + 4)
        assert quality == [3, 2, 1, 2][row]
        for param in (0, 1, 2):
            b.put(0x1FD0674, param)
            b.run(0xD5EE0, 0xD5F0C)
            raw = b.get(0x1FBEC4E, 2)
            assert raw == (0x123 if param == 1 else 0)
            b.put(0x1FD71A9, 0x55AA55, 3)
            b.run(0x127280, 0x1272EC)
            flag = int(raw == 0x123 if b.digest == STOCK else quality == 1)
            assert b.get(0x1FD71A9, 3) == 0x550055 + (flag << 8)
            rows.append(dict(row=row, quality=quality, raw_field=raw, flag=flag))
    return rows


def movie(image, index, fast):
    b = Bench(image)
    # Enter the native size switch after preliminary UI work, stop before its epilogue.
    b.put(CFG + 7, 1, 1)
    b.run(0x155208, 0x15526C, r4=index)
    size = b.get(CFG + 0x28)
    assert size == [28, 3, 1, 0][index]
    assert b.get(CFG + 7, 1) == int(index != 0)
    b.run(0x1552FC, r0=int(not fast))
    assert b.get(CFG + 7, 1) == fast
    b.put(ACTIVE + 8, size)  # model the transition from saved to active size
    b.put(ACTIVE + 0x64, 100)
    b.run(0x12EB54, r0=DESC)
    setup = b.get(DESC)
    assert setup == ([4, 2, 3, 4] if fast else [5, 1, 0, 0])[index]
    result = dict(size_code=size, fast=fast, forced=bool(fast and index == 0), setup=setup)
    if fast:
        dims = b.run(0x129824, 0x129868)[:2]
        assert dims == [[160, 120], [640, 480], [320, 240], [160, 120]][index]
        b.run(0xA76B8, 0xA77D0, r4=DESC)
        fields = [b.get(DESC + n) for n in (0x30, 0x34)]
        assert fields == [[800, 600], [640, 480], [320, 240], [160, 120]][index]
        # Include the frame counter, R5 initialization and native descriptor fill.
        b.run(0x12989C, 0x129A10, r0=DESC, stack_delta=0x104 + 24)
        frame = b.get(SP - 0x104 - 24)
        assert frame == [0, 2, 3, 4][index]
        # Assume monitor state 1, the common path requested at 0x8a740.
        b.put(0x1FC07E8, 1, 1)
        b.put(DESC, frame)
        regs = b.run(0xB7CA8, 0xB7D8C, r0=DESC, stack_delta=36 + 20)
        out = [regs[4], regs[12]]
        assert out == [[1136, 576], [640, 480], [320, 240], [160, 120]][index]
        result.update(
            setup_dimensions=dims, descriptor=fields, frame_mode=frame, frame_geometry_mode1=out
        )
    b.run(0x129044, r1=DESC)
    assert b.get(DESC + 0x38) == fast
    b.run(0xA9064, 0xA90BC, r7=DESC)
    result.update(fps=b.get(0x1FC4E18), interval=b.get(0x1FC4E14))
    assert (result["fps"], result["interval"]) == ((30, 33333) if fast else (15, 66666))
    return result


def intervals(image):
    b = Bench(image)
    rows = []
    for selector in (0, 1, 24, 25, 30):
        b.put(DESC + 0x38, selector)
        b.run(0xA9064, 0xA90BC, r7=DESC)
        rows.append([selector, b.get(0x1FC4E18), b.get(0x1FC4E14)])
        assert rows[-1][1:] == ([30, 33333] if selector == 1 else [15, 66666])
    return rows
