"""F810 board fragments, all inputs synthetic except the pinned firmware."""
import struct

from .f810 import CONFIG, RETURN, SCRATCH, STACK, check, execute


def word(value):
    return struct.pack("<I", value)


def boot(image, sample, port, status, *, delayed=False):
    """Stop at the stock copy helper. Do not initialize a device or run the overlay."""
    stream = [("write", 0xff124000, 4, 0x04070000), ("write", 0xff124000, 4, 0x05070000)]
    if delayed:
        stream.append(("read", 0xff124000, 4, 0))
    stream += [("read", 0xff124000, 4, 0x04000000), ("read", 0xff12402c, 4, sample << 2)]
    candidate = 199 <= sample <= 211 and port & 1
    stream.extend([("read", 0xff116050, 4, port)] *
                  (1 if not candidate else 2 if port & 16 else 3))
    if candidate and not port & 0x30:
        stream.append(("read", 0xb0200060, 2, status))
    alternate = bool(candidate and not port & 0x30 and status & 128)
    result = execute(image, 0x800002ec, saved={"FP": STACK}, io=stream, stops=(0x80000504,))
    src, dest, words = (int(result["registers"][k], 16) & 0xffffffff for k in ("a0", "a1", "a2"))
    check((src, dest, words*4) == (0x9f850000 if alternate else 0x9f880000, 0x8008d000,
                                 0x2f080 if alternate else 0x217d40), "Incorrect overlay selection")
    return dict(result, sample=sample, port=port, status=status, delayed=delayed,
                overlay="alternate" if alternate else "application")


def settings(image, magic, initial):
    # Begin after the storage read, with a synthetic 40 KiB settings block.
    result = execute(image, 0x800aadb4, ram=[(CONFIG, 0xa000)], saved={"S0": CONFIG+0x203},
                     data=[(CONFIG+0xbe, bytes([initial])), (CONFIG+0x202, struct.pack("<H", magic))],
                     stops=(0x800aae1c,), reads=[(CONFIG+0xbe, 1)], timeout_ms=5000)
    value = int(result["readback"][0], 16)
    check(value == (initial if magic == 0xaa55 else 0), "Incorrect setting restoration")
    branch = execute(image, 0x801f4b74, ram=[(CONFIG+0xbe, 1)],
                     data=[(CONFIG+0xbe, bytes([value]))], stops=(0x801f4b88, 0x801f4b98))
    check(branch["stop"] == ("0x801f4b88" if value == 2 else "0x801f4b98"), "Startup gate")
    return dict(marker=hex(magic), supplied=initial, loaded=value, restore=result, branch=branch)


def service(image, command, fields):
    """Internal stock dispatcher from staged RAM. No USB framing or transfer."""
    packet = (word(command) + bytes(12) + b"".join(map(word, fields))).ljust(36, b"\0")
    # The registration at 0x801d3c30 selects this callback table and settings capacity.
    capacity = image.read(0x80282334, 4)
    check(capacity == word(0xa000), "Settings size mismatch")
    return execute(image, 0x801e5928, service_state=True, ram=[
        (0x802e0b80, 0x460), (0x802ae8c0, 4), (CONFIG+0xbe, 2)],
        data=[(0x802a4504, capacity), (0x802e0b80, word(len(packet))), (0xa02e0bd0, packet),
              (0x802e0fd4, word(0x80282320)), (CONFIG+0xbe, b"\x01\x55")],
        reads=[(0x802e0dd0, 40), (0x802e0ba8, 20)], stops=(0x801d4150, RETURN))


def service_checks(image):
    read = service(image, 0x1a0002, (2, 1, 0, 0xbe, 2))
    response, state = map(bytes.fromhex, read["readback"])
    check(read["stop"] == hex(RETURN) and response[4:12] == bytes(8)
          and response[36:38] == b"\x01\x55" and state[:4] == word(0x124), "Settings read failed")
    rejected = service(image, 0x450006, (0x25f,))
    response, state = map(bytes.fromhex, rejected["readback"])
    check(rejected["stop"] == hex(RETURN) and response[4:12] == word(1)+word(65535)
          and state[12:20] == bytes(8), "Unexpected diagnostic selector result")
    fixed = service(image, 0x450006, (0x100,))
    check(fixed["stop"] == "0x801d4150" and fixed["registers"]["a1"] == "0xffffffffbfffa000"
          and bytes.fromhex(fixed["readback"][1])[12:] == word(0xa04cf400)+word(0x1020),
          "Unexpected source, destination or length for fixed diagnostic")
    return dict(settings=read, unsupported_selector=rejected, before_external_copy=fixed)


def script(image):
    # Only the parser runs. No event delivery, card, task scheduler or function dispatch.
    text = b"key FMODE ON\r\nwait 10\r\nEND\r\n"
    result = execute(image, 0x801f5e34, ram=[(0x802e18f0, 0xeff4), (0xa04cf400, len(text)+8)],
                     data=[(0xa04cf400, text), (0x802f08e0, word(len(text)))],
                     reads=[(0x802e18fc, 4)] + [(0x802e1900+i*204, 64) for i in range(4)])
    count, *records = map(bytes.fromhex, result["readback"])
    ids = [int.from_bytes(row[:4], "little") for row in records]
    check(count == word(4) and ids == [17, 12, 22, 24] and records[0][24:30] == b"FMODE\0",
          "Unexpected automation records")
    event = execute(image, 0x801f5938, args=[SCRATCH, SCRATCH+20, SCRATCH+40],
                    ram=[(SCRATCH, 60)], data=[(SCRATCH, records[0][24:])],
                    stops=(0x800fde10,))
    check(event["registers"]["a0"] == "0x11", "Unexpected F key event")
    return dict(parser=result, ids=ids, before_event=event)


def sensitivity(image, index, mode, special, flag):
    """Stop before either display helper. Inputs are raw fields, without mode assumptions."""
    result = execute(image, 0x80201be8, saved={"S0": 0, "S1": index},
                     ram=[(0x802f4340, 4), (0x802f4034, 4), (SCRATCH, 0x50)],
                     data=[(0x802f4340, word(SCRATCH)), (0x802f4034, word(SCRATCH+4)),
                           (SCRATCH, word(flag)), (SCRATCH+4, word(mode)), (SCRATCH+68, word(special))],
                     stops=(0x8020eb90, 0x8020e998))
    other = index in (0, 5) and (flag & 0x8000 or (mode != 0 if index == 0 else special == 4))
    check(result["stop"] == ("0x8020e998" if other else "0x8020eb90"), "ISO display path")
    return dict(result, index=index, field_0=mode, field_40=special, flags=flag)


def board(image):
    return dict(boot=[boot(image, *case, delayed=i == 2) for i, case in enumerate([
        (198, 1, 128), (199, 1, 128), (211, 1, 128), (212, 1, 128),
        (200, 0, 128), (200, 17, 128), (200, 33, 128), (200, 1, 0)])],
        settings=[settings(image, m, v) for m, v in [(0, 2), (0xaa55, 0), (0xaa55, 1), (0xaa55, 2)]],
        service=service_checks(image), automation=script(image),
        iso=[sensitivity(image, index, *inputs) for index in range(6)
             for inputs in [(0, 0, 0), (1, 0, 0), (0, 4, 0), (0, 0, 0x8000)]])
