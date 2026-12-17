"""Independent foreground completion and cooperative-work contracts.

These are offline call/byte oracles, not MCU timing or physical LCD models.
"""
from dataclasses import dataclass
from unicorn import UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE


def require_completion(events, *, ready=True, control=True, modes=(1, 0), token=0x4567):
    """A consumed ready key must still complete the stock foreground message.

    Input is the ordered (entry, argument-sequence) trace, including unrelated
    services. Timeout is different from a ready packet consumed by the GUI.
    """
    actual = [(entry, tuple(args[:2] if entry == 0x2BFC4 else args[:1]))
              for entry, args in events if entry in (0x2BFC4, 0x2A51C)]
    expected = []
    if ready:
        if control:
            expected.append((0x2BFC4, (0x92890000 | (token & 0xFFFF), 2)))
        expected.extend((0x2A51C, (mode,)) for mode in modes)
    if actual != expected:
        raise AssertionError(f"Foreground completion missing/reordered: {actual!r}; expected {expected!r}")
    return actual


@dataclass(frozen=True)
class TickBudget:
    stride: int = 184
    height: int = 240
    max_rows: int = 16
    max_reads: int = 1

    def __post_init__(self):
        if (self.stride <= 0 or self.height <= 0 or not 0 <= self.max_rows <= self.height
                or self.max_reads < 0):
            raise ValueError("Invalid framebuffer or cooperative-work budget")

    def check(self, before, after, *, reads_before, reads_after, settled=False):
        if len(before) != self.stride * self.height or len(after) != len(before):
            raise ValueError("Framebuffer lengths differ from declared layout")
        reads = reads_after - reads_before
        if reads_before < 0 or reads < 0:
            raise ValueError("Read counters must be cumulative and nonnegative")
        rows = {index // self.stride for index, (left, right) in enumerate(zip(before, after))
                if left != right}
        if len(rows) > (0 if settled else self.max_rows) or reads > (0 if settled else self.max_reads):
            raise AssertionError(f"Callback exceeded work budget: {len(rows)} rows, {reads} reads; settled={settled}")
        return {"changed_rows": len(rows), "reads": reads, "settled": settled}


# Native stock setup 0x6cdd0 -> setter 0x13264, Global v973u-75.
# Y/chroma triplets establish neutral preview values, not calibrated LCD output.
NEUTRAL_PALETTE = {1: (254, 0, 0), 2: (0, 0, 0), 6: (128, 0, 0)}


def neutral_rgb(index):
    if index not in NEUTRAL_PALETTE:
        raise ValueError("Only stock neutral palette indices 1, 2 and 6 are established")
    y, _, _ = NEUTRAL_PALETTE[index]
    return y, y, y


class WorkObserver:
    """Measure writes even when a redraw reproduces the same framebuffer.

    Block instruction totals are estimates. Host hook ordering, substituted
    callees and translated block extents preclude any cycle/uptime claim.
    Install outside emulation; SparcCpu invalidates already translated code.
    """
    def __init__(self, cpu, *, framebuffer=0x1000000, budget=None, read_entry=0x20098):
        self.cpu = cpu
        self.budget = budget or TickBudget()
        self.framebuffer = framebuffer
        self.end = framebuffer + self.budget.stride * self.budget.height
        self.read_entry = read_entry
        self.closed = False
        self.reset()
        self.hooks = [cpu.hook_add(UC_HOOK_BLOCK, self._block),
                      cpu.hook_add(UC_HOOK_MEM_WRITE, self._write,
                                   begin=framebuffer, end=self.end - 1)]

    def reset(self):
        self.rows = set()
        self.reads = self.blocks = self.instructions = self.writes = 0

    def _block(self, _cpu, address, size, _data):
        self.blocks += 1
        self.instructions += size // 4
        self.reads += int(address == self.read_entry)

    def _write(self, _cpu, _access, address, size, _value, _data):
        first, last = max(address, self.framebuffer), min(address + size, self.end)
        if first < last:
            self.writes += 1
            self.rows.update(range((first - self.framebuffer) // self.budget.stride,
                                   (last - 1 - self.framebuffer) // self.budget.stride + 1))

    def finish(self, *, settled=False, max_instructions=None):
        if self.closed:
            raise ValueError("Work observer is closed")
        record = {"written_rows": len(self.rows), "framebuffer_writes": self.writes,
                  "raw_read_entries": self.reads, "blocks": self.blocks,
                  "approx_instructions": self.instructions,
                  "timing_claim": "none; block estimates are not cycles or physical latency"}
        if (len(self.rows) > (0 if settled else self.budget.max_rows)
                or self.reads > (0 if settled else self.budget.max_reads)
                or max_instructions is not None and self.instructions > max_instructions):
            raise AssertionError(f"Callback work exceeded declared budget: {record}")
        return record

    def close(self):
        for handle in self.hooks:
            self.cpu.hook_del(handle)
        self.hooks.clear()
        self.closed = True
