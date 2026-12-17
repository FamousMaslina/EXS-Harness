"""Stock update screens drawn by original camera code in initialized RAM."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.experiment import machine
from c2re.firmware import PROFILES, load_firmware
from c2re.mmio import Transfers
from c2re.sparc import NativeBlocks, ARCH_REGS
from unicorn import sparc_const as r

# Entry, helper boundaries, startup records and RAM window.
SCREENS = {
    "global": (0x72cf4, (0x6cdd0, 0x6a830, 0x6d334), 0xf7ef8, 0x1700000),
    "japan": (0x72b84, (0x6cc60, 0x6a6c0, 0x6d1c4), 0xf7e70, 0x1700000),
    "e2500": (0xa127c, (0x88ef4,), 0x19ef40, 0x4700000),
    "e4500": (0xe38d4, (0x1d520, 0xa34ac, 0x17ecc), 0x1eb440, 0x4f00000),
}
EXPECTED = {
    "global": "0dccdf81897dce200788fe75d18f7d762dc56dbd0533a032381bfce09313b10a",
    "e2500": "ca46779ad390776909a847a24c83f4467c492c985e4ec48b8abfe6cb3e6ea087",
    "e4500": "144564204bd03d181668ffba14ddd0086ecc44cb4204a792ae21d6c0f79249e1",
}


def preview(frame, nikon, path):
    import pymupdf
    width, stride = (384, 192) if nikon else (460, 184)
    palette = [0, 0, 114, 255, 45, 65, 125, 255, 140, 155, 170, 185, 200, 215, 235, 250]
    if not nikon:
        palette = [0,254,0,70,100,160,128,220]
    pixels = bytearray()
    for y in range(240):
        for x in range(width):
            if nikon:
                pos = y*stride + 4*(x//8)
                idx = int.from_bytes(frame[pos:pos+4], "big") >> (4*(x%8)) & 15
            else:
                pos = y*stride + 2*(x//5)
                idx = int.from_bytes(frame[pos:pos+2], "big") >> (3*(4-x%5)) & 7
            pixels.append(palette[idx])
    pymupdf.Pixmap(pymupdf.csGRAY, width, 240, bytes(pixels), False).save(str(path))


def render(fw, out):
    key = fw.region
    entry, helpers, table, ram = SCREENS[key]
    nikon = key in ("e2500", "e4500")
    frame, size = (0x4000800, 46080) if nikon else (0x1000000, 44160)
    cpu, end = machine(fw, [(ram, 0x100000), (frame & -4096, 0x20000), (0x7000000, 0x10000)])
    stack = 0x700f000
    cpu.reg_write(r.UC_SPARC_REG_SP, stack)
    events = []
    for address in range(table, table+36, 12):
        dst, src, count = unpack(">III", fw.read(address, 12))
        if not ram <= dst < dst+count <= ram+0x100000:
            raise ValueError("Invalid GUI initialization span")
        cpu.mem_write(dst, fw.read(src, count) if src else bytes(count))
    cpu.mem_write(frame+size, b"\xa5"*16)
    io = Transfers(cpu, [] if nikon else [("write", "0xa0042c", "4", "1")])
    division = {"global": (0xdd66c, 0xdd700), "japan": (0xdd534, 0xdd5c8)}.get(key, ())
    runner = NativeBlocks(cpu, (*helpers, *division), end)

    def call(pc, *args):
        for index, value in enumerate(args):
            cpu.reg_write(ARCH_REGS[8+index], value)
        cpu.reg_write(r.UC_SPARC_REG_O7, end-8)
        for _ in range(4096):
            hit = runner.run(pc, timeout_us=1_000_000)
            if hit == end:
                if cpu.reg_read(r.UC_SPARC_REG_SP) != stack:
                    raise RuntimeError("GUI stack imbalance")
                return cpu.reg_read(r.UC_SPARC_REG_O0)
            a, b = [cpu.reg_read(reg) for reg in (r.UC_SPARC_REG_O0, r.UC_SPARC_REG_O1)]
            value = 0
            if hit in division:
                a, b = (x if x < 2**31 else x-2**32 for x in (a, b))
                if not b or (a == -2**31 and b == -1):
                    raise ValueError("Unsupported GUI signed division")
                q = (abs(a)//abs(b)) * (-1 if (a < 0) != (b < 0) else 1)
                value = q if hit == division[0] else a-q*b
            events.append([hex(hit), a, b, value])
            cpu.reg_write(r.UC_SPARC_REG_O0, value & 0xffffffff)
            pc = cpu.reg_read(r.UC_SPARC_REG_O7)+8
        raise RuntimeError("GUI helper budget exceeded")

    try:
        if nikon:
            cpu.mem_write(frame, b"\x33"*size)
            if key == "e2500":
                cpu.mem_write(0x47eab80, bytes(4))
                cpu.mem_write(0x47f1651, b"\x01")
            else:
                cpu.mem_write(0x4feac90, bytes(4))
                cpu.mem_write(0x4fdf44a, b"\x01")
                cpu.mem_write(0x4ff2ae2, b"\x01")
        else:
            call(0x121ac, 1)
        call(entry, 2)
        if key == "e2500":
            # Host requests refresh of the staged character grid. Cells and blits run natively.
            grid = cpu.mem_read(0x47df248, 270)
            for y in range(9):
                x = 0
                while x < 30:
                    wide = 0x81 <= grid[y*30+x] <= 0x98
                    call(0x11f58 if wide else 0x120f4, y, x)
                    x += 2 if wide else 1
        io.check()
    finally:
        runner.close()
        if io.fault:
            raise io.fault
    data = bytes(cpu.mem_read(frame, size))
    digest = sha256(data).hexdigest()
    if digest != EXPECTED.get(key, EXPECTED["global"]) or cpu.mem_read(frame+size, 16) != b"\xa5"*16:
        raise RuntimeError(f"Unverified framebuffer or damaged guard: {digest}")
    (out / "framebuffer.bin").write_bytes(data)
    preview(data, nikon, out / "screen.png")
    return {"image": fw.identity(), "entry": hex(entry), "state": 2, "framebuffer": hex(frame),
            "framebuffer_sha256": digest, "artifacts": ["framebuffer.bin", "screen.png"],
            "setup_helpers_returning_zero": [hex(x) for x in helpers],
            "signed_division_remainder": [hex(x) for x in division], "helper_calls": events,
            "display_mmio": io.trace, "explicit_grid_refresh": key == "e2500",
            "scope": "Native UI and glyph writes, initialized RAM/orientation, illustrative gray palette. No flash."}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--region", choices=PROFILES, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(render(load_firmware(args.region), args.out)))
