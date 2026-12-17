"""Strict ordered transfer fixture for custom camera routines."""
from unicorn import sparc_const as r


class Transfers:
    def __init__(self, cpu, events):
        self.trace = []
        self.fault = None
        self.pending = []
        pages = set()
        for op, address, width, value in events:
            a, n, v = (int(x, 0) for x in (address, width, value))
            if (op not in ("read", "write") or n not in (1, 2, 4) or a % n
                    or not 0 <= a < 2**32 or not 0 <= v < (1 << (8*n))):
                raise ValueError("Expected read/write, aligned address, width 1/2/4, value fitting that width")
            pages.add(a & -4096)
            self.pending.append((op, a, n, v))
        if len(pages) > 64 or len(self.pending) > 4096:
            raise ValueError("MMIO transfer budget exceeded")
        for page in sorted(pages):
            cpu.mmio_map(page, 4096, self.read, page, self.write, page)

    def transfer(self, cpu, op, address, size, value=None):
        i = len(self.trace)
        if i >= len(self.pending) or self.pending[i][:3] != (op, address, size):
            raise ValueError(f"Unexpected {op} at {address:#x}/{size} on transfer {i+1}")
        expected = self.pending[i][3]
        if op == "write" and value != expected:
            raise ValueError(f"Write {value:#x} at {address:#x} differs from {expected:#x}")
        self.trace.append({"pc": hex(cpu.reg_read(r.UC_SPARC_REG_PC)), "operation": op,
                           "address": hex(address), "width": size, "value": hex(expected)})
        return expected

    def read(self, cpu, offset, size, base):
        try:
            return self.transfer(cpu, "read", base+offset, size)
        except Exception as exc:
            self.fault = exc
            cpu.emu_stop()
            return 0  # ctypes requires an integer. The entire result is discarded.

    def write(self, cpu, offset, size, value, base):
        try:
            self.transfer(cpu, "write", base+offset, size, value)
        except Exception as exc:
            self.fault = exc
            cpu.emu_stop()

    def check(self):
        if self.fault:
            raise self.fault
        if len(self.trace) != len(self.pending):
            raise ValueError("Execution ended with unconsumed MMIO expectations")
        return {"source": "user-supplied ordered fixture", "trace": self.trace}
