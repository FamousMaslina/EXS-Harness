"""Bounded C-720 board runs. Never import a C-2 CPU, device address or guest ABI."""
from dataclasses import asdict
from pathlib import Path
import struct

from .c720 import BOOT, SDRAM, STACK, ROOT, call, check, digest
from .st20 import CPU, RETURN
from .smartmedia import CardImage
from .fat import FatVolume
from .imaging import decode_photo


class Script:
    """Consume exactly one width- and value-checked trace. No other MMIO."""
    def __init__(self, items):
        self.items, self.log = items, []
        self.addresses = {x[1] for x in items}

    def handles(self, a):
        return a in self.addresses

    def transfer(self, pc, a, width, value):
        index = len(self.log)
        check(index < len(self.items), "Unplanned MMIO")
        op, addr, size, data = self.items[index]
        check((op, addr, size) == ("read" if value is None else "write", a, width)
              and value in (None, data), f"Incorrect MMIO at transfer {index}")
        self.log.append((hex(pc), op, hex(a), size, data))
        return data


def startup(images):
    # Firmware setup stores, with explicit timer and ready line substitutions.
    writes = [(0x40400000+i*4, v) for i, v in enumerate([
        0x46d1, 0x60b0, 0x620a, 2, 0x6d1, 0xabb0, 0xab0b, 2,
        0x6d1, 0x6c00, 0x6c00, 0, 0x6d1, 0x6c00, 0x6c00, 0])]
    writes.insert(0, writes.pop(3))
    writes.extend([(0x20030070, 1), (0x20030004, 1), (0x20030064, 1),
                   (0x20030000, 3), (0x20030040, 512), (0xc8000000, 810),
                   (0xc8000004, 65528), (0xc8000008, 298), (0xc800000c, 3418),
                   (0xc8000070, 195), (0xc8000058, 34), (0xc8000060, 1)])
    writes.extend(struct.iter_unpack("<II", images.boot[0x13678:0x13700]))
    items = [("write", a, 4, v) for a, v in writes]
    items[18:18] = [("read", 0x20030010, 4, v) for v in (0, 18)]
    items[21:21] = [("read", 0x20030068, 4, 1)]*2
    script = Script(items)
    bus = images.bus(script)
    c = CPU(bus, BOOT+0x12730, STACK, 0, 0, BOOT+12)
    c.run(BOOT+0x12818, 10000)
    check(len(script.log) == len(items) and c.a == SDRAM and c.w == 0xc0062730, "Startup mismatch")
    return dict(execution=c.state(), mmio=script.log, fixture="C=0x4000000c, timer 0/18, ready=1")


class Media:
    """U900 SmartMedia read phases and host DMA. The guest supplies row and transfer geometry."""
    def __init__(self, images, card):
        self.card = card
        self.bus = images.bus(self)
        self.trace = []
        self.reads = 0
        self.cache = {}
        self.cycles = 4 if card.mib > 32 else 3
        self.bus.access(0, SDRAM+93242*4, 2, self.cycles)

    def handles(self, a):
        return 0x20080000 <= a < 0x20080100 or a == 0x20010364

    def transfer(self, pc, a, width, value):
        check(width == 4, "SM bus width")
        off = a-0x20080000
        if value is None:
            if off == 0x1c:
                value = self.ctrl
            elif off == 0x58:
                value = self.syndrome
            elif off == 0x20 and self.spare:
                value = self.spare.pop(0)
            else:
                raise ValueError(f"Unknown SmartMedia read {a:#x}")
        elif off == 0x1c:
            check(value in (0, 8, 16), "Unknown latch phase")
            self.ctrl = value
        elif off == 0x20:
            check(self.ctrl in (8, 16) and value <= 255, "Unknown SM bus cycle")
            self.cycles_out.append((self.ctrl, value))
        elif off in (0, 4, 8, 12, 40, 44, 48, 52, 56) or a == 0x20010364:
            self.reg[a] = value
            if off == 4:
                self.dma(value)
        else:
            raise ValueError(f"Unknown SmartMedia write {a:#x}")
        if self.reads == 0:
            self.trace.append((hex(pc), hex(a), value))
        return value

    def dma(self, mode):
        check(mode == 11 and self.reg == {
            0x20080000: 0, 0x20080004: 11, 0x20080008: 8, 0x2008000c: 255,
            0x20080028: 7, 0x2008002c: 512, 0x20080030: SDRAM+0x10000,
            0x20080034: 16, 0x20080038: 0x922124, 0x20010364: 128}, "SM DMA registers")
        check(self.cycles_out == [(8, 255), (8, 0), (16, 0)] +
              [(16, b) for b in self.row.to_bytes(self.cycles-1, "little")], "SM command/address")
        page = self.card.raw[self.row*528:self.row*528+528]
        self.bus.put(self.reg[0x20080030], page[:512])
        self.spare = list(page[512:])

    def read_sector(self, lba):
        check(not self.bus.failed, "Discard failed media session")
        if lba in self.cache:
            return self.cache[lba]
        check(self.reads < 32768, "Sector budget")
        row = self.row = self.card.row(lba)
        expected = self.card.expected(lba)
        self.ctrl, self.reg, self.cycles_out, self.spare = 0, {}, [], []
        bus, ctx, buf = self.bus, SDRAM+0x8000, SDRAM+0x10000
        bus.put(ctx+52, struct.pack("<IIII", row, 1, buf, buf+512))
        call(bus, 0x4008cb2c, [SDRAM, ctx])
        check(bus.access(0, SDRAM+93249*4) == 0x4008cb68, "Unexpected ready callback")
        call(bus, 0x4008cb68, [SDRAM, ctx])
        check(len(self.spare) == 16, "Missing DMA")
        call(bus, 0x4008d008, [SDRAM, 0x20080020, buf+512])
        check(not self.spare and bus.read(buf+512, 16) == self.card.raw[row*528+512:row*528+528],
              "OOB readback failed")
        self.syndrome = 0
        for half in range(2):
            idx = half*256
            diff = int.from_bytes(bus.read(buf+idx, 256), "little") ^ int.from_bytes(expected[idx:idx+256], "little")
            check(diff.bit_count() <= 1, "ECC outside single-bit contract")
            if diff:
                byte, bit = divmod(diff.bit_length()-1, 8)
                self.syndrome |= (0x8000 | bit << 8 | byte) << (16*half)
        result = call(bus, 0x4008cc5c, [SDRAM, ctx, buf, bus.read(buf+516, 1)[0]])
        data = bus.read(buf, 512)
        check(result.a == 0 and data == expected, "Native data status/ECC failed")
        self.reads += 1
        self.cache[lba] = data
        return data


def source(path, limit):
    p = Path(path)
    check(p.is_file() and 0 < p.stat().st_size <= limit, "Invalid fixture file size")
    return p.read_bytes()


def storage(images, args, out):
    path = args.card
    mode = args.command
    check(path or mode == "board", "Provide a card image")
    raw = source(path, 262144*528) if path else bytes(range(256))*32
    identifier = bytes.fromhex(args.nand_id) if getattr(args, "nand_id", None) else None
    card = CardImage(raw, format=getattr(args, "card_format", "logical"), identifier=identifier)
    media = Media(images, card)
    result = dict(card=card.identity(), fixture="Host mapping, DMA and syndrome. Native SM command, address, OOB and correction.")
    if mode == "board":
        result["startup"] = startup(images)
        (out/"sectors.bin").write_bytes(media.read_sector(args.row))
    else:
        volume = FatVolume(media.read_sector, card.input_sectors)
        files = volume.list_files()
        result.update(files=[asdict(x) for x in files], filesystem=volume.identity())
        if mode == "playback" or args.file:
            photos = [x for x in files if x.path.upper().endswith((".JPG", ".JPEG"))]
            index = args.index
            if args.file:
                name = "/"+args.file.replace("\\", "/").strip("/")
                photos = [x for x in photos if x.path.upper() == name.upper()]
                check(len(photos) == 1, "Missing or ambiguous JPEG")
                index = 1
            check(1 <= index <= len(photos), "JPEG index out of bounds")
            result["playback"] = playback(images, volume.read_file(photos[index-1]), out, args.native_metadata)
    result.update(first_sector_trace=media.trace, reads=media.reads)
    if path:
        check(source(path, 262144*528) == raw, "Card changed")
    return result


def metadata(images, data):
    buf, descriptor = SDRAM+0x200000, SDRAM+0x10000
    bus = images.bus(ram=((SDRAM, 0x100000), (buf, len(data))))
    bus.put(buf, data)
    cpu = call(bus, 0x40063bac, [SDRAM, descriptor, buf], stack=SDRAM+0xf0000)
    check(cpu.a == 0, f"Stock Exif error {cpu.a:#x}")
    pointer, size = struct.unpack("<II", bus.read(descriptor+20, 8))
    result = dict(execution=cpu.state())
    if size:
        check(buf <= pointer <= buf+len(data)-size, "Thumbnail outside supplied file")
        thumbnail = bus.read(pointer, size)
        check(thumbnail.startswith(b"\xff\xd8") and thumbnail.endswith(b"\xff\xd9"),
              "Invalid stock thumbnail range")
        result.update(offset=pointer-buf, length=size, sha256=digest(thumbnail))
    return result


def playback(images, data, out, native=False):
    import pymupdf
    rgb, decoder = decode_photo(data)
    descriptor, buf = SDRAM+0x10000, SDRAM+0x200000
    bus = images.bus(ram=((SDRAM, 0x100000), (buf, len(data))))
    bus.put(buf, data)
    bus.put(descriptor, struct.pack("<III", 0, buf, len(data)))
    cpu = call(bus, 0x40054e4c, [SDRAM, descriptor], stack=SDRAM+0xf0000)
    bits, width, height = struct.unpack("<HHH", bus.read(descriptor+16, 6))
    check(cpu.a == 0 and bits == 8 and [width, height] == decoder["source_dimensions"],
          "Guest SOF differs from host")
    pymupdf.Pixmap(pymupdf.csRGB, 320, 240, rgb, False).save(str(out/"preview.png"))
    return dict(native=cpu.state(), width=width, height=height, bits=bits, decoder=decoder,
                metadata=metadata(images, data) if native else None)


def capture(images, args):
    class Tick:
        def handles(self, a):
            return a == 0x20000464

        def transfer(self, pc, address, width, value):
            check((pc, width, value) == (0x4009ede8, 4, None), "Unexpected timer use")
            return 10

    width, height = args.width, args.height
    if not args.sensor and width is None and height is None:
        width, height = 320, 240
    check(width and height and 1 <= width <= 1984 and 1 <= height <= 1488, "Supply valid frame dimensions")
    n = width*height*2
    samples = source(args.sensor, n) if args.sensor else bytes(n)
    check(len(samples) == n and all(x < 4 for x in samples[::2]), "Expected 10-bit BE16 samples")
    bus = images.bus(Tick(), ((SDRAM, 0x800000),))
    p = SDRAM+0x10000
    bus.put(p, struct.pack("<II", p+8, p+12)+b"cam\0capture\0")
    bus.put(SDRAM+97057*4, struct.pack("<4H", 0, 0, width, height))
    stack = SDRAM + 0x7ff000
    bus.access(0, stack, 4, RETURN)
    bus.access(0, stack+12, 4, p)

    def service(cpu):
        allocate = cpu.pc == 0x400a07f4
        check(cpu.a == SDRAM and cpu.b == (48 if allocate else p+256), "Packet service arguments")
        cpu.pc = bus.access(0, cpu.w)
        cpu.a = p+256 if allocate else 0
        return True

    c = CPU(bus, 0x4009e88c, stack, SDRAM, 2)
    c.run(0x400a4028, 10000, hooks={0x400a07f4: service, 0x400a2f08: service})
    packet = p+256
    check(bus.access(0, c.b, 2) == 7 and bus.access(0, packet, 2) == 7
          and bus.access(0, c.b+8) == bus.access(0, packet+4), "Wrong capture packet")
    frame = bus.access(0, bus.access(0, packet+4)+6*4)
    check(bus.read(frame+12, 4) == struct.pack("<HH", width, height), "Wrong frame geometry")
    target = bus.access(0, frame+24)
    check(target == 0xc0144800 and target+n < c.w, "Unexpected guest destination")
    bus.put(target, samples)
    check(bus.read(target, n) == samples, "Frame readback failed")
    return dict(native=c.state(), packet=bus.read(packet, 36).hex(), target=hex(target),
                width=width, height=height, sha256=digest(samples),
                fixture="cam capture diagnostic. Host allocation, setup reply, tick and BE16 frame injection. No sensor or JPEG save.")


def exercise(images, args, out):
    if args.command in ("card", "board") or getattr(args, "card", None):
        check(not getattr(args, "photo", None), "Choose a photo or a card")
        return storage(images, args, out)
    result = {}
    if args.command in ("capture", "camera"):
        result["capture"] = capture(images, args)
    if args.command in ("playback", "camera"):
        check(not getattr(args, "file", None) and args.index == 1, "Selection requires a card image")
        result["playback"] = playback(images, source(args.photo or ROOT/"PICT0001.JPG", 16 << 20), out, getattr(args, "native_metadata", False))
    return result
