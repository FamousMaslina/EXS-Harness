"""Host replay of the V2.1 B3 half-press indicator on two indexed planes."""

from .c720_overlay import PITCH, SIZE

# Seven rows, six little-endian words per row, immediately left of the RAW badge.
POSITIONS = tuple((140 + row) * PITCH + 24 + col for row in range(7) for col in range(0, 24, 4))
CLEAR = bytes(4)


class Label:
    """Supply the five packed bitmaps. Plane submission order is a test input."""

    def __init__(self, inks):
        self.inks = tuple(inks)
        if (len(self.inks) != 5 or any(type(b) is not bytes or len(b) != 168 for b in self.inks)
                or any(self.inks[0])):
            raise ValueError("Expected five 24 by 7 byte labels with a transparent first entry")
        self.planes = [bytearray(SIZE), bytearray(SIZE)]
        self.badge = [0, 0]

    def submit(self, selector, activity, *, mode=3, painting=False, enabled=True, interrupt=None):
        """enabled combines the remaining UI, focus, dial and half-press predicates."""
        if selector not in (0x501, 0x502):
            return
        n = selector - 0x501
        plane = self.planes[n]
        old = self.badge[n]
        admitted = (enabled and not painting and type(activity) is int and 1 <= activity <= 4
                    and mode == (5 if activity == 4 else 3))
        new = activity if admitted else 0
        if not old and not new:
            return

        previous = self.inks[old]
        for i, pos in enumerate(POSITIONS):
            seen = plane[pos:pos + 4]
            if seen != CLEAR and seen != previous[4*i:4*i + 4]:
                new = 0
                break

        target = self.inks[new]
        for i, pos in enumerate(POSITIONS):
            before = previous[4*i:4*i + 4]
            ink = target[4*i:4*i + 4]
            seen = plane[pos:pos + 4]
            if seen == ink:
                continue
            if seen == CLEAR or seen == before:
                if interrupt is not None:
                    interrupt(plane, i)
                if plane[pos:pos + 4] == seen:
                    plane[pos:pos + 4] = ink
            elif old and not new:
                for j, value in enumerate(before):
                    if plane[pos + j] == value:
                        plane[pos + j] = 0
        self.badge[n] = new
