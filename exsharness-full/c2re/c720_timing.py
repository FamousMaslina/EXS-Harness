"""B3 release timestamps. The host supplies ticks, never hardware timing."""

MASK = 0xFFFFFFFF
CODES = (1, 2, 11, 12, 13)
HZ = 3_000_000  # approximate calibration from the Flash button study


def _word(value):
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError("Expected an unsigned 32-bit word")
    return value


class Timing:
    """One enabled B3 timing buffer. Repeated events replace the same slot."""

    def __init__(self):
        self.reset(0)

    @property
    def words(self):
        return tuple(self._words)

    def reset(self, tick):
        self._words = [_word(tick)] + [0] * 31

    def stamp(self, slot, tick):
        if _word(slot) not in range(1, 7):
            raise ValueError("Expected a release milestone in 1..6")
        self._words[slot] = _word(tick)

    def exchange(self, stage, code, end, tick):
        if _word(end) > 1:
            raise ValueError("Expected send (0) or receive (1)")
        if _word(stage) in (2, 4):
            index = CODES.index(code) if _word(code) in CODES else len(CODES)
            self._words[(8 if stage == 2 else 20) + 2 * index + end] = _word(tick)


def decode(words):
    """Reject incomplete and stale windows in ticks before rounding to milliseconds."""
    if len(words) != 32 or any(type(v) is not int or not 0 <= v <= MASK for v in words):
        return None
    if not (words[0] and words[2] and words[6]) or bool(words[3]) != bool(words[4]):
        return None
    total = (words[6] - words[0]) & MASK
    if not 0 < total <= 30 * HZ:
        return None
    offsets = [(v - words[0]) & MASK if v else None for v in words]
    if any(v is not None and v > total for v in offsets):
        return None
    milestones = [v for v in offsets[:7] if v is not None]
    if sorted(milestones) != milestones:
        return None

    def ms(i, start=0):
        if offsets[start] is not None and offsets[i] is not None:
            return round((offsets[i] - offsets[start]) * 1000 / HZ, 3)

    pairs = {}
    for label, base in (("prep", 8), ("post", 20)):
        for slot, code in enumerate((*CODES, "other")):
            i = base + 2 * slot
            a, b = offsets[i:i + 2]
            if a is None and b is None:
                continue
            if a is None or b is None or b < a:
                return None
            pairs[f"{label}_{code}"] = [ms(i), ms(i + 1), ms(i + 1, i)]
    return dict(start_tick=words[0], approx_ms=ms(6), prep_to_selector=ms(2),
                first_worker_to_last_return=ms(4, 3), worker_return_to_notify=ms(6, 4),
                preview_stop_offsets=[ms(1), ms(5)], last_exchanges=pairs)


def route(stage, flags, prior, reply):
    """Native USER 1.030 preview gate with synthetic queues, callbacks and time."""
    from . import c720 as cam, st20
    from .c720_focus import finish
    from .c720_shutter import G, STAGE, _image

    if (_word(stage) not in (2, 4) or _word(flags) not in (0, 16)
            or _word(prior) not in (32, 33, 35, 36) or _word(reply) not in (0, 7)):
        raise ValueError("Outside the recorded gate fixture")
    bus = _image().bus()
    w = cam.STACK
    gate, state = G + 5918 * 4, G + 4305 * 4

    def put(address, value, width=4):
        bus.access(0, address, width, value)

    def get(address):
        return bus.access(0, address)

    put(gate, 2)
    put(gate + 14, 1, 2)
    put(state, flags)
    put(state + 4, 16, 2)
    put(state + 10, prior, 2)
    put(STAGE, stage)
    put(w, st20.RETURN)
    put(w + 12, 0x23 if stage == 2 else 0x22)
    put(w + 16, 1)
    events = []
    timing = Timing()
    now = 0

    def preview(cpu):
        nonlocal now
        assert cpu.a == G and cpu.b in (6, 7)
        events.append(["preview", cpu.b])
        now += 100
        return finish(cpu)

    def transfer(cpu):
        nonlocal now
        params = get(cpu.w + 12)
        msg = get(params)
        assert cpu.a == G and get(params + 8) == MASK
        if cpu.pc == 0x400A50A0:
            assert get(params + 4) == 16
            code = get(msg + 8)
            timing.exchange(stage, code, 0, now)
            events.append(["send", code, cpu.b, get(msg)])
            now += 50
        else:
            assert get(params + 4) == 12 and events[-1][0] == "send" and cpu.b == events[-1][3]
            put(msg, reply, 2)
            now += 50
            timing.exchange(stage, events[-1][1], 1, now)
            events.append(["reply", reply])
        return finish(cpu)

    hooks = {pc: finish for pc in (0x4006ED38, 0x4006F3B0, 0x4006F4A8, 0x4006F2D0, 0x4006F104)}
    hooks.update({0x40076910: preview, 0x400A50A0: transfer, 0x400A508C: transfer})
    cpu = st20.CPU(bus, 0x4006EA60, w, G, state)
    cpu.run(st20.RETURN, limit=100000, seconds=3, hooks=hooks)
    assert cpu.w == w and bus.access(0, gate + 6, 2) == 0
    return dict(events=events, rc=cpu.a, state=bus.read(state, 16).hex(),
                ticks=timing.words, synthetic=True)
