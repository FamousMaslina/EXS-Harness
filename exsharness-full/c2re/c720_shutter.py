"""Offline release coordinator fragments with a host-scheduled event consumer.

Ticks order events only. The caller supplies worker status and tracking data.
No timers, optics, RTOS, exposure engine or storage writes are modeled.
"""

from functools import lru_cache

from . import c720 as cam, st20
from .c720_1030 import Installed
from .c720_af import translate
from .c720_focus import finish

G, STAGE, ACTIVE = 0xC00C3000, 0xC0121B94, 0xC00C8E78
RELEASE, PREVIEW = cam.STACK - 24576, cam.STACK - 28672
SCRATCH = 0xC01CA000


@lru_cache(maxsize=1)
def _image():
    return Installed()


class Coordinator:
    """Execute the two native sender fragments on independent synthetic RAM."""

    def __init__(self, image):
        self.bus = image.bus()
        self.tokens = []
        self.pauses = []
        self.notices = []
        self.put(RELEASE + 20, STAGE)
        self.put(RELEASE + 32, G)
        self.put(PREVIEW + 44, G)
        self.put(ACTIVE, 1)
        self.hooks = {
            0x400A50A0: self.enqueue,
            0x40070CF0: lambda c: finish(c, SCRATCH),
            0x4006E6F8: finish,
            0x400271C0: self.notify,
        }

    def get(self, a):
        return self.bus.access(0, a)

    def put(self, a, v):
        self.bus.access(0, a, 4, v)

    def notify(self, cpu):
        assert cpu.b in (0x04000030, 0x04000031)
        self.notices.append(cpu.b)
        return finish(cpu)

    def enqueue(self, cpu):
        params = self.get(cpu.w + 12)
        msg = self.get(params)
        token = self.get(msg + 4)
        assert self.get(params + 4) == 16 and self.get(params + 8) == 0xFFFFFFFF
        phase = self.get(STAGE)
        if token == 0x1202:
            assert cpu.b == 0x2261CCB8 and phase == 2
        else:
            assert cpu.b == 0x2340ACC3 and (phase, token) in ((2, 0x1201), (4, 0x1301))
            assert self.get(self.get(msg + 12)) == (0x10001 if phase == 2 else 0x10002)
            preview = st20.CPU(self.bus, 0x40076A26, PREVIEW)
            preview.run(0x40076A32, limit=128, seconds=1)
            assert preview.w == PREVIEW and self.get(ACTIVE - 4) == 1
            self.pauses.append(phase)
            self.put(ACTIVE, 0)
            self.put(ACTIVE - 4, 0)
            if phase == 2:
                self.put(ACTIVE, 1)
        self.tokens.append(token)
        return finish(cpu)

    def segment(self, entry, stop):
        cpu = st20.CPU(self.bus, entry, RELEASE)
        cpu.run(stop, limit=50000, seconds=2, hooks=self.hooks)
        assert cpu.w == RELEASE and self.get(RELEASE + 16) == 0

    def prepare(self):
        self.segment(0x40072D8D, 0x40072D98)
        assert self.tokens == [0x1202, 0x1201]
        self.segment(0x40072E03, 0x40072E06)
        assert self.get(STAGE) == 3

    def complete(self, result):
        self.bus.access(0, 0xC00C73EE, 2, result)
        self.segment(0x40072E0E, 0x40072EA3)
        assert self.get(STAGE) == 6 and self.get(STAGE + 8) == result
        assert self.tokens[-1] == 0x1301 and self.pauses == [2, 4]
        assert self.notices == (
            [] if not result else [0x04000030 if result == 0x300 else 0x04000031]
        )


def replay(
    *,
    worker=0,
    position=426,
    tracking=426,
    previous=None,
    zoom=46,
    ready_tick=3,
    up_tick=4,
    resume_tick=4,
    full_tick=None,
    cancel_tick=None,
    preset=False,
    hold=False,
    veto=False,
):
    """Script the documented single-shot case. Hold denotes an otherwise validated MF hold."""
    schedule = []
    # Stable order for ties is a test policy, not a measured task priority.
    for name, tick in (
        ("cancel", cancel_tick),
        ("ready", ready_tick),
        ("resume", resume_tick),
        ("full", full_tick),
        ("up", up_tick),
    ):
        if tick is None and name in ("cancel", "full"):
            continue
        if type(tick) is not int or tick < 0:
            raise ValueError("Nonnegative integer fixture ticks required")
        schedule.append((tick, name))
    if (
        type(zoom) is not int
        or not 1 <= zoom <= 46
        or any(type(x) is not int or not -32768 <= x <= 32767 for x in (position, tracking))
    ):
        raise ValueError("Invalid zoom or signed reference")
    coordinator = Coordinator(_image())
    coordinator.prepare()
    tele = (
        zoom == 46 and 293 <= position <= 527 and position == tracking and not preset and not veto
    )
    eligible = tele and previous == position and 380 <= position <= 450
    seed = None
    readiness = jobs = result = 0
    released = resumed = canceled = False
    events = sorted(schedule, key=lambda pair: pair[0])
    for _, event in events:
        if event == "cancel":
            canceled = True
            seed = None
            result = 0
        if canceled:
            continue
        if event == "ready":
            result = 0 if preset else translate(worker, _image())
            coordinator.complete(result)
            readiness |= 5
            if coordinator.notices:
                readiness |= 2
            if resumed:
                coordinator.put(ACTIVE, 1)
        elif event == "resume":
            resumed = True
            coordinator.put(ACTIVE, 1)
        elif event == "full" and not released:
            readiness |= 8
        elif event == "up":
            released = True
            if tele and result == 0x300 and resumed and not jobs:
                seed = position
        if not (released or veto or jobs):
            matched = preset and hold and position == tracking
            if readiness == 15 or (readiness == 13 and matched):
                jobs = 1
    return dict(
        tokens=coordinator.tokens,
        pauses=coordinator.pauses,
        notices=coordinator.notices,
        result=result,
        readiness=readiness,
        jobs=jobs,
        seed=seed,
        eligible=eligible,
        events=events,
        hardware=False,
        scope="native senders and preview stop, synthetic queues, contacts and admission",
    )
