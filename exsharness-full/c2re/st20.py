"""Bounded ST20-C1 integer interpreter. No implicit memory or peripheral responses."""
from collections import deque
from time import monotonic

MASK = 0xffffffff
RETURN = 0xfffffffc
PRIMARY = "j ldlp pfix ldnl ldc ldnlp nfix ldl adc fcall cj ajw eqc stl stnl opr".split()
OPS = """
rev dup rot arot add sub mul wsub not and or shl shr jab timeslice breakpoint
addc subc mac umac smul smacinit smacloop biquad divstep unsign saturate gt gtu order orderu ashr
xor xbword xsword bitld bitst bitmask statusset statusclr statustst rmw lbinc sbinc lsinc lsxinc ssinc lwinc
swinc ecall eret run stop signal wait enqueue dequeue ldtdesc ldpi gajw ldprodid io swap32 nop
""".split()


def signed(x, bits=32):
    sign = 1 << (bits - 1)
    return (x & (sign - 1)) - (x & sign)


def decode(data, i=0):
    """Decode a prefixed operation, including alignment pfix zero bytes."""
    arg = 0
    for end in range(i, min(i + 16, len(data))):
        op, nibble = divmod(data[end], 16)
        arg |= nibble
        if op not in (2, 6):
            return end + 1 - i, op, signed(arg)
        arg = ((~arg if op == 6 else arg) << 4) & MASK
    raise ValueError(f"Truncated or overlong ST20 prefix at offset {i:#x}")


def listing(data, address):
    i = 0
    while i < len(data):
        size, op, n = decode(data, i)
        pc = address + i
        name = f"{PRIMARY[op]} {n}"
        if op == 15 and 0 <= n < len(OPS):
            name = OPS[n]
        if op in (0, 9, 10):
            name += f" -> {(pc+size+n)&MASK:#010x}"
        yield f"{pc:08x}  {data[i:i+size].hex():<24} {name}"
        i += size


class Bus:
    def __init__(self, rom, ram, device=None):
        self.rom = tuple(rom)
        self.ram = []
        self.device = device
        self.failed = False
        for base, size in ram:
            if (not 0 <= base < base + size <= RETURN or
                    sum(len(x) for _, x in self.ram) + size > 32 << 20 or
                    any(base < p+len(x) and p < base+size for p, x in (*self.rom, *self.ram))):
                raise ValueError("Invalid or overlapping ST20 RAM")
            self.ram.append((base, bytearray(size)))

    def span(self, address, size, mode="read"):
        if self.failed or size < 1:
            raise ValueError("Discard stopped bus or correct empty access")
        for regions in ((self.rom,) if mode == "execute" else
                        (self.ram,) if mode == "write" else (self.ram, self.rom)):
            for base, data in regions:
                i = address - base
                if 0 <= i <= len(data) - size:
                    return data, i
        raise ValueError(f"Unmapped ST20 {mode} at {address:#x} size {size}")

    def read(self, address, size):
        data, i = self.span(address, size)
        return bytes(data[i:i+size])

    def put(self, address, raw):
        data, i = self.span(address, len(raw), "write")
        data[i:i+len(raw)] = raw

    def access(self, pc, address, width=4, value=None):
        address &= MASK
        if address % width:
            raise ValueError(f"Unaligned ST20 access {address:#x}/{width}")
        if value is not None:
            value &= (1 << (8*width))-1
        if self.failed:
            raise ValueError("Discard failed bus")
        if self.device and self.device.handles(address):
            return self.device.transfer(pc, address, width, value)
        if value is None:
            return int.from_bytes(self.read(address, width), "little")
        self.put(address, value.to_bytes(width, "little"))


class CPU:
    def __init__(self, bus, pc, w, a=0, b=0, c=0):
        self.bus, self.pc, self.w = bus, pc, w
        self.a, self.b, self.c = (v & MASK for v in (a, b, c))
        self.steps = 0
        self.trace = deque(maxlen=32)
        self.cache = {}

    def state(self):
        return dict(steps=self.steps, pc=hex(self.pc), w=hex(self.w),
                    abc=[hex(x) for x in (self.a, self.b, self.c)],
                    recent_pc=[hex(i) for i in self.trace])

    def run(self, stop, limit=1000000, seconds=5, hooks=None):
        if self.bus.failed or not 1 <= limit <= 260000000 or not 0 < seconds <= 480:
            raise ValueError("Invalid ST20 budget or failed bus")
        deadline = monotonic() + seconds
        try:
            while self.pc != stop:
                if self.steps >= limit or (self.steps % 512 == 0 and monotonic() >= deadline):
                    raise TimeoutError("ST20 watchdog")
                self.trace.append(self.pc)
                if hooks and self.pc in hooks and hooks[self.pc](self):
                    self.steps += 1
                    continue
                ins = self.cache.get(self.pc)
                if ins is None:
                    data, i = self.bus.span(self.pc, 1, "execute")
                    ins = decode(data, i)
                    if len(self.cache) < 65536:
                        self.cache[self.pc] = ins
                self.step(*ins)
                self.steps += 1
            return self.state()
        except Exception as exc:
            self.bus.failed = True
            raise RuntimeError(f"{exc} at {self.pc:#x}, {self.state()}") from exc

    def step(self, size, op, n):
        at, pc, w = self.pc, self.pc + size, self.w
        a, b, c = self.a, self.b, self.c
        access = self.bus.access
        if op == 0:
            pc += n
        elif op == 1:
            a, b, c = w + n*4, a, b
        elif op == 3:
            a = access(at, a + n*4)
        elif op == 4:
            a, b, c = n, a, b
        elif op == 5:
            a += n*4
        elif op == 7:
            a, b, c = access(at, w + n*4), a, b
        elif op == 8:
            a += n
        elif op == 9:
            access(at, w, 4, pc)
            pc += n
        elif op == 10:
            # ST20-C1 manual 4.6.3: only the fall-through path rotates the stack.
            if not a:
                pc += n
            else:
                a, b, c = b, c, a
        elif op == 11:
            w += n*4
        elif op == 12:
            a = int(a == (n & MASK))
        elif op == 13:
            access(at, w + n*4, 4, a)
            a, b, c = b, c, a
        elif op == 14:
            access(at, a + n*4, 4, b)
            a, b, c = c, a, b
        elif n == 0:
            a, b = b, a
        elif n == 1:
            b, c = a, b
        elif n == 2:
            a, b, c = b, c, a
        elif n == 3:
            a, b, c = c, a, b
        elif n == 8:
            a = ~a
        elif n == 13:
            pc, a, b, c = a, b, c, a
        elif n in (33, 34):
            a = signed(a, 8 if n == 33 else 16)
        elif n == 37 and a <= 32:
            a = 1 << a
        elif 42 <= n <= 48:
            width = (1, 1, 2, 2, 2, 4, 4)[n-42]
            if n in (43, 46, 48):
                access(at, a, width, b)
                a, b, c = c, a+width, b
            else:
                value = access(at, a, width)
                a, b, c = signed(value, 16) if n == 45 else value, b, a+width
        elif n == 58:
            a += pc
        elif n == 59:
            w, a = a, w
        elif n == 63:
            pass
        else:
            if n == 4:
                val = b + a
            elif n == 5:
                val = b - a
            elif n == 6:
                val = b * a
            elif n == 7:
                val = a + b*4
            elif n == 9:
                val = b & a
            elif n == 10:
                val = b | a
            elif n == 11 and a <= 32:
                val = b << a
            elif n == 12 and a <= 32:
                val = b >> a
            elif n == 27:
                val = int(signed(b) > signed(a))
            elif n == 28:
                val = int(b > a)
            elif n == 31 and a <= 32:
                val = signed(b) >> a
            elif n == 32:
                val = a ^ b
            else:
                name = OPS[n] if 0 <= n < len(OPS) else n
                raise ValueError(f"Unsupported ST20-C1 operation/operand {name}")
            a, b, c = val, c, a
        self.pc, self.w = pc & MASK, w & MASK
        self.a, self.b, self.c = a & MASK, b & MASK, c & MASK

    # Let existing fixtures skip their local CJ workaround.
    step.taken_cj_fixed = True
