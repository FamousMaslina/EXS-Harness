"""SU-525 RAW selection and two setup phases. No actual DMA, RAF or flash."""
import struct

from .f810 import execute, validate
from .f810_capture import CMD, LOW, MID, REG, STACK, UI, U32, Trial, grant_resource
from .f810_controls import ASPECT, CURSOR, FIELDS, ISO, QUALITY, SIZE, Slider, bounds


def policy(image):
    """Isolate the selector, F action and mode reconciliation with supplied UI state."""
    validate(image.data)
    slider = Slider(image, 6)
    slider.put(0x802F4F90, U32(1))
    slider.put(ASPECT, b"\x01")
    slider.put(CURSOR, b"\x01")
    for addr, value in ((SIZE, 3), (QUALITY, 3), (ISO, 7)):
        slider.put(addr, U32(value))
    action = slider.invoke(0x80255880)
    mode = execute(image, 0x8025616C, ram=[(FIELDS, 256), (ASPECT, 1)],
                   data=[(FIELDS, U32(6)), (ISO, U32(7)), (SIZE, U32(3)),
                         (QUALITY, U32(3)), (ASPECT, b"\x01")],
                   reads=[(SIZE, 4), (QUALITY, 4)], stops=(0x80256244,))
    return dict(selector=bounds(image, 6, context=1), action=action,
                after_action=[slider.word(a) for a in (SIZE, QUALITY, ISO)],
                after_mode=mode["readback"],
                restore=[slider.invoke(0x8025A054, i) for i in range(6)])


def capture(image, iso):
    """Inject RAW after reconciliation. The ISO argument is a camera code."""
    if type(iso) is not int or not 1 <= iso <= 8:
        raise ValueError("Expected SU-525 ISO code 1 through 8")
    validate(image.data)
    t = Trial(image)
    run = t.run
    for offset, value in ((0, 6), (0x58, 3), (0x60, 3), (0x68, iso)):
        t.put(UI + offset, U32(value))
    t.put(0x802D3004, U32(UI))
    t.put(0x802D3C68, U32(1))
    flag = run(0x80117248)["result"]
    assert flag == 1
    run(0x801481DC, MID, UI, flag)
    t.put(0x802D3BB0, t.get(MID, 0x84))
    row = run(0x801166C4)["result"]
    assert row == 0
    geometry = struct.unpack("<6I", image.read(0x8026F1B0 + 24 * row, 24))
    run(0x80149FF4, CMD, MID, MID + 0x84, 0)
    assert (t.word(CMD + 20), t.word(CMD + 24)) == (7, iso)
    grant_resource(t, run)

    # Enter the native producer and copy separately. The AE task is absent.
    run(0x80197638, end=0x80197648)
    run(0x80180958, end=0x80180968)
    gain = t.word(0x802D95B0)
    assert gain == t.word(0x802D9468) == run(0x80189D80, iso)["result"]
    assert t.get(0x802D95A4, 8) == bytes(8)
    run(0x8017C96C, end=0x8019FA94)
    run(0x8019FA94, end=0x8008D698)
    assert run(0x8019F7DC, end=0x800D6B00)["a0"] == 9
    dma = struct.unpack("<7I", t.get(STACK - 0x50, 28))
    assert dma[4] == dma[6] == 2048 * 1540 * 2
    run(0x8017CC2C, end=0x8017CD78)
    serial = [int(v, 16) & 1023 for _, op, addr, v in t.trace
              if op == "write" and int(addr, 16) == REG + 88 and int(v, 16) >> 10 == 0x40000]
    assert len(serial) == 2
    return dict(row=geometry, command=t.get(LOW, 136).hex(), index=gain, trim=0,
                dma=dma, serial=serial, mmio=t.trace)
