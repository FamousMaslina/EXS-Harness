"""Host replay of C-720UZ B3/B5 sampling, visibility and two-plane ownership.

The caller supplies luma and the order of callbacks. No LCD/vblank timing.
Each display byte covers two adjacent pixels at the same palette index.
"""

AREAS = ((64, 48, 768), (240, 144, 960), (320, 210, 1400))
PITCH, HEIGHT = 160, 210
SIZE = PITCH * HEIGHT


def palette(y, cb, cr):
    if any(type(n) is not int or not 0 <= n < 256 for n in (y, cb, cr)):
        raise ValueError("Expected three byte channels")
    return (y << 8) | (cb & 0xF0) | (cr >> 4)


def sites(area, density):
    if area not in range(len(AREAS)) or density not in (0, 20, 50, 75, 100):
        raise ValueError("Unknown sampling area or density percentage")
    w, h, base = AREAS[area]
    limit = w * h * 5 // 16
    return 8 * ((base * 100 + (limit - base) * density + 400) // 800)


def _bands(area, density):
    count = sites(area, density)
    width, height, _ = AREAS[area]
    x0, y0 = (320 - width) // 4, (210 - height) // 2
    groups = width // 16
    rows, extra = divmod(count // 8, groups)
    for blocks, n in ((groups - extra, rows), (extra, rows + 1)):
        if blocks:
            cuts = [y0 + (height * i + n // 2) // n for i in range(n + 1)]
            yield x0, blocks * 8, list(zip(cuts, cuts[1:]))
            x0 += blocks * 8


def _samples(luma, left, width, a, b, threshold):
    # Accumulate one bit per sample. Four luma columns per ink byte.
    bits = 0
    last = min(419, 2 * b)
    mid = (a + b) * 640
    for i in range(width):
        x = (left + i) * 4
        dx = luma[mid + min(639, x + 4)] - luma[mid + x]
        for y in range(2 * a, last, 4):
            dy = luma[min(y + 4, last) * 640 + x] - luma[y * 640 + x]
            if dx * dx + dy * dy > threshold * threshold:
                bits |= 1 << i
                break
    return bits


def dense(luma, area, density, threshold, blocked=(), badge=False):
    """Return admitted segment count and byte offsets. Pass both planes' occupied offsets."""
    if len(luma) != 640 * 420 or threshold not in (20, 36) or density == 0:
        raise ValueError("Expected a dense mode, a 640 by 420 luma plane and threshold 20 or 36")
    blocked = set(blocked)
    marks = 0
    ink = set()
    for left, width, bands in _bands(area, density):
        rows = [0] + [_samples(luma, left, width, a, b, threshold) for a, b in bands] + [0]
        for i, (a, b) in enumerate(bands, 1):
            # Horizontal joins cross groups. Diagonals stay within a group of eight.
            horizontal = (rows[i] << 1) | (rows[i] >> 1)
            for j in range(0, width, 8):
                x = left + j
                if a < 45 and b > 38 and x < 132 and x + 8 > 24:
                    continue
                if badge and a < 150 and b > 132 and x < 108 and x + 8 > 52:
                    continue
                near = ((rows[i - 1] | rows[i + 1]) >> j) & 255
                bits = (rows[i] >> j) & ((horizontal >> j) | near | (near << 1) | (near >> 1)) & 255
                while bits:
                    k = (bits & -bits).bit_length() - 1
                    bits &= bits - 1
                    segment = range(a * PITCH + x + k, b * PITCH + x + k, PITCH)
                    if blocked.isdisjoint(segment):
                        ink.update(segment)
                        marks += 1
    return marks, ink


class Overlay:
    def __init__(self):
        self.planes = [bytearray(SIZE), bytearray(SIZE)]
        self.owned = {}
        self.pending = 0

    def paint(self, indices, ink):
        indices = set(indices)
        if ink not in (0x22, 0x66) or any(type(i) is not int or not 0 <= i < SIZE for i in indices):
            raise ValueError("Invalid overlay extent or ink")
        a, b = self.planes
        for i in indices:
            if not (a[i] or b[i]):
                a[i] = b[i] = ink
                self.owned[i] = ink

    def submit(self, plane, phase="scan", visible=True):
        if plane not in (0, 1) or phase not in ("scan", "exclusive"):
            raise ValueError("Invalid plane or submit phase")
        if not visible:
            self.retire()
        elif phase == "exclusive":
            self.pending |= 1 << plane
        else:
            dst = self.planes[plane]
            for i, ink in self.owned.items():
                if not dst[i]:
                    dst[i] = ink

    def finish(self):
        for plane in (0, 1):
            if self.pending & (1 << plane):
                self.submit(plane)
        self.pending = 0

    def retire(self):
        self.pending = 0
        while self.owned:
            i, ink = self.owned.popitem()
            for dst in self.planes:
                if dst[i] == ink:
                    dst[i] = 0
