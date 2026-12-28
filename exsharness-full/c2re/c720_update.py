"""S0031001 update task, including the code linked to internal SRAM."""
import struct

from .c720 import BOOT, USER, DATA, SDRAM, STACK, digest, check, word_sum, unpack
from .st20 import CPU, RETURN

STAGE = SDRAM + 0x200000
PORT = BOOT + 0x80000
SIZE = 0x200000


def offset(a):
    if BOOT <= a < BOOT+0x100000:
        return a-BOOT
    if DATA <= a < DATA+0x100000:
        return a-DATA+0x100000
    raise ValueError(f"Outside the two NOR windows {a:#x}")


class Flash:
    """A copied 16-Mbit array. Geometry follows the stock 0x00898891 table."""
    def __init__(self, initial):
        check(len(initial) == SIZE, "Expected 2 MiB NOR")
        self.raw = bytearray(initial)
        self.mode = "array"
        self.erased = []
        self.words = 0
        self.blank_bytes = 0
        self.status = 0x80

    def handles(self, a):
        return BOOT <= a < BOOT+0x100000 or DATA <= a < DATA+0x100000

    def program(self, address, data):
        pos = offset(address)
        check(self.erased and pos == self.next and len(data) and not len(data)%2
              and pos+len(data) <= self.end, "Out-of-order or unbounded block program")
        check(self.raw[pos:pos+len(data)] == b"\xff"*len(data), "Programming dirty NOR")
        self.raw[pos:pos+len(data)] = data
        self.next += len(data)
        self.words += len(data)//2

    def transfer(self, pc, a, width, value):
        pos = offset(a)
        if value is None:
            if self.mode == "array":
                return int.from_bytes(self.raw[pos:pos+width], "little")
            if self.mode == "identify" and width == 2 and a in (PORT, PORT+2):
                return 0x89 if a == PORT else 0x8891
            if self.mode == "status" and a == PORT and width == 2:
                return self.status
        elif width == 2:
            if self.mode == "program":
                self.program(a, value.to_bytes(2, "little"))
                self.mode = "status"
                return
            if self.mode == "erase" and value == 0xd0:
                size = 8192 if pos < 65536 else 65536
                check(pos%size == 0 and pos not in self.erased,
                      "Unexpected erase block")
                self.raw[pos:pos+size] = b"\xff"*size
                self.next, self.end = pos, pos+size
                self.erased.append(pos)
                self.mode = "status"
                return
            if a == PORT and self.mode in ("array", "identify", "status"):
                modes = {0x90: "identify", 0xff: "array", 0x70: "status", 0x50: "status",
                         0x40: "program", 0x20: "erase"}
                if value in modes:
                    self.mode = modes[value]
                    return
        raise ValueError(f"Unexpected NOR {self.mode} access {a:#x}/{width} value={value}")


def replay(images, initial=None, *, system=False, slow=False, progress=None):
    """Run the service event to its LED wait or system reset boundary, without any host device."""
    if initial is None:
        initial = images.boot + b"\xa5"*(SIZE-len(images.boot))
    check(initial[:0x20000] == images.boot, "NOR must match the running S0031001 boot image")
    flash = Flash(initial)
    bus = images.bus_with_code(flash)
    for i in range(20):
        size, src, dst = struct.unpack_from('<III', images.boot, 0x13554+i*12)
        if dst >= SDRAM and src != 0x80000000:
            bus.put(dst, bus.read(src, size))
    bus.put(SDRAM+0xb4, bytes(4))
    bus.access(0, STACK, 4, RETURN)
    events, led, calls = [], [], {}
    expected = bytearray(initial)
    total = 0x20000 if system else len(images.raw)
    file = "S0031001.bin" if system else "E0031036.bin"
    blocks = [(BOOT, images.boot)] if system else images.rom[1:]
    for base, block in blocks:
        pos = offset(base)
        expected[pos:pos+len(block)] = block

    def event(label, pc, **detail):
        record = dict(label=label, pc=hex(pc), done=flash.words*2 + flash.blank_bytes, total=total, **detail)
        events.append(record)
        if progress:
            progress(record)

    def substitute(cpu):
        pc, a, b, w = cpu.pc, cpu.a, cpu.b, cpu.w
        def local(i):
            return bus.access(pc, w+4*i)
        value = 0
        calls[hex(pc)] = calls.get(hex(pc), 0)+1
        if pc == BOOT+0x9ed4:
            value = 1
            event("Update event", pc)
        elif pc == BOOT+0x10d40:
            message = bus.read(b, 48).split(b"\0")[0].strip()
            check(message == b"update start\n.", f"Stock diagnostic {message!r}")
        elif pc == BOOT+0x9ec4:
            packet = bus.read(b, 4)
            check(packet in (b"O\x02\0\xff", b"O\x02\0\x05"), f"Unexpected LED {packet.hex()}")
            led.append(packet.hex())
            event("Card LED on" if packet[-1] == 255 else "Card LED blinking", pc, packet=packet.hex())
        elif pc == BOOT+0x8e30:
            check(b == 0 and local(3) == 1800, "Mount contract")
            event("SmartMedia mount fixture", pc)
        elif pc == BOOT+0x8f44:
            folder, mask, dest, length = struct.unpack("<4I", bus.read(b+4, 16))
            check(bus.read(folder, 11) == b"DCOLYMP    " and dest == STAGE, "File request")
            pattern = bus.read(mask, 11)
            check(pattern in (b"E003????BIN", b"S003????BIN"), "Unknown mask")
            if pattern[0] == ord(file[0]):
                payload = images.boot if system else images.raw
                check(length == len(payload), "File bound")
                bus.put(dest, payload)
                bus.access(pc, b+32, 4, len(payload))
                event("Read DCOLYMP/"+file, pc)
            else:
                value = 0xe00
        elif pc == BOOT+0x8ca4:
            length = local(3)
            check((b, length) in ((STAGE, 0xe0000), (STAGE+0xe0000, 0xd0000)), "Transform range")
            event("Decode user section", pc, length=length)
            if slow:
                return False
            bus.put(b, unpack(bus.read(b, length)))
        elif pc == 0x8000182c:
            length = local(3)
            check(length in (0x20000, 0xd0000, 0xe0000), "Sum length")
            check(b in (STAGE, STAGE+0xe0000, USER, DATA, BOOT), "Sum source")
            block = (bus.read(b, length) if b >= STAGE else flash.raw[offset(b):offset(b)+length])
            check(not word_sum(block), "Full 32-bit sum mismatch")
            event("Check copied NOR sum" if local(0) == 0x800017fa else "Check input sum", pc, length=length)
            if slow:
                return False
        elif pc == 0x80001bd4:
            # Stock blank check (returns nonzero if any halfword differs).
            size = local(3)
            check(0 < size <= 65536 and size%2 == 0 and flash.mode == "array", "Blank check bounds")
            data = bus.read(b, size) if STAGE <= b <= STAGE+total-size else flash.raw[offset(b):offset(b)+size]
            value = int(data != b"\xff"*size)
            if slow:
                return False
        elif pc == 0x80001b58:
            src, words = local(3), local(4)
            check(words in (4096, 32768) and STAGE <= src <= STAGE+total-2*words, "Program bounds")
            check(flash.mode == "array" and flash.next == offset(b), "Missing sector erase")
            # Leave both boundary halfwords to the original programming worker.
            return False
        elif pc == 0x80001b70:
            index, count, address, src = local(5), local(11), local(6), local(10)
            check(count in (4096, 32768) and 0 <= index < count, "Halfword loop")
            if index != 1:
                return False
            check(flash.mode == "array", "Unexpected programming mode")
            size = (count-2)*2
            flash.program(address, bus.read(src, size))
            for slot, x in [(5, count-1), (6, address+size), (10, src+size)]:
                bus.access(pc, w+slot*4, 4, x)
            return False
        elif pc == 0x80001ae1:
            pos = flash.erased[-1]
            if flash.next == pos and expected[pos:flash.end] == b'\xff'*(flash.end-pos):
                flash.blank_bytes += flash.end-pos
                flash.next = flash.end
            check(cpu.a == 0 and flash.next == flash.end and flash.raw[pos:flash.end] == expected[pos:flash.end],
                  f"Block readback mismatch {pos:#x}")
            event(f"Verified block {len(flash.erased):02d}", pc, offset=hex(pos))
            return False
        elif pc == 0x800017c3:
            if slow and local(5):
                return False
            descriptor = local(10)
            dest, address, length = struct.unpack("<III", bus.read(descriptor+4, 12))
            check(dest in (USER, DATA, BOOT) and (dest, length) in [(p, len(x)) for p, x in blocks]
                  and STAGE <= address <= STAGE+total-length, "Copy verification bounds")
            check(bus.read(address, length) == flash.raw[offset(dest):offset(dest)+length],
                  "Whole section readback")
            if slow:
                return False
            bus.put(address, flash.raw[offset(dest):offset(dest)+length])
            bus.access(pc, descriptor+4, 4, dest+length)
            bus.access(pc, w+20, 4, length)
            bus.access(pc, w+28, 4, address+length)
            cpu.pc = 0x800017e1
            return True
        else:
            check(pc in services and a == SDRAM, "Unexpected service call")
        cpu.pc, cpu.a = local(0), value
        return True

    services = {BOOT+x for x in (0x9bf0, 0x109f0, 0x10a04, 0xd3e4, 0xd410)}
    hooks = dict.fromkeys(services | {BOOT+x for x in (0x9ed4, 0x10d40, 0x9ec4, 0x8e30, 0x8f44, 0x8ca4)}
                          | {0x8000182c, 0x80001bd4, 0x80001b58, 0x80001b70, 0x80001ae1, 0x800017c3},
                          substitute)
    if slow:
        del hooks[0x80001b70]
    cpu = CPU(bus, BOOT+0x942c, STACK, SDRAM)
    stop = 0x80001968 if system else BOOT+0x97c0
    state = cpu.run(stop, 260000000, 480, hooks)
    check(flash.mode == "array" and flash.raw == expected and flash.words*2 + flash.blank_bytes == total,
          "Whole array differs or programming incomplete")
    check(led == (["4f0200ff"] if system else ["4f0200ff", "4f020005"]), "LED sequence incomplete")
    if system:
        event("Boot restart boundary", stop)
    return dict(file=file, events=events, led=led, execution=state, hooks=calls,
                before=digest(initial), after=digest(flash.raw), bytes_verified=SIZE,
                blank_bytes=flash.blank_bytes, programmed_words=flash.words,
                substitutions=["event 1, watchdog, debug output, lock and interrupt services",
                               "host SmartMedia file and missing sibling, sub-CPU packet sink",
                               "immediate-ready NOR"] +
                              ([] if slow else ["bulk middle halfwords per block", "host lane conversion, blank test, bulk readback and sum"]),
                slow=slow)
