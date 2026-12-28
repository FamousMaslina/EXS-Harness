"""Opt-in stock SU-525 controls. The original CLI set remains at 13."""

import struct
from .f810 import DIGEST, Image, execute

if not __debug__:
    raise RuntimeError("Run F810 controls with assertions enabled")


def automation():
    image = Image()
    keys = {
        "FMODE": 17,
        "C_DIAL+": 26,
        "C_DIAL-": 27,
        "S1": 9,
        "S2": 10,
        "UP": 4,
        "DOWN": 5,
        "LEFT": 6,
        "RIGHT": 7,
        "EXE_M": 3,
    }
    cases = [
        (name, state, number | flag)
        for name, number in keys.items()
        for state, flag in (("ON", 0), ("OFF", 128))
    ]
    text = "".join(f"key {name} {state}\r\n" for name, state, _ in cases).encode() + b"END\r\n"
    count = len(cases) + 2
    result = execute(
        image,
        0x801F5E34,
        ram=[(0x802E18F0, 0xEFF4), (0xA04CF400, len(text) + 8)],
        data=[(0xA04CF400, text), (0x802F08E0, struct.pack("<I", len(text)))],
        reads=[(0x802E18FC, 4), (0x802E1900, count * 204)],
    )
    length, records = map(bytes.fromhex, result["readback"])
    assert int.from_bytes(length, "little") == count
    assert [records[i * 204] for i in range(count)] == [17] * len(cases) + [22, 24]
    evidence = dict(
        workarounds=dict(result["workarounds"]),
        sha256=image.identity()["sha256"],
        parser=result["entry"],
        parser_steps=result["instructions"],
        conditions="Synthetic text in RAM. Each freshly parsed row tested at index zero. "
        "Start after scheduling checks and stop before event delivery or variable assignment.",
        events=[],
        constant_zero=[],
    )
    for i, (name, state, expected) in enumerate(cases):
        record = records[i * 204 : (i + 1) * 204]
        assert record[24:44].rstrip(b"\0") == name.encode()
        assert record[44:64].rstrip(b"\0") == state.encode()
        event = execute(
            image,
            0x801F58D8,
            ram=[(0x802E18F8, 212)],
            data=[(0x802E1900, record)],
            stops=(0x800FDE10,),
        )
        assert int(event["registers"]["a0"], 16) == expected
        evidence["workarounds"].update(event["workarounds"])
        evidence["events"].append(
            dict(
                name=name,
                state=state,
                event=hex(expected),
                entry=event["entry"],
                stop=event["stop"],
            )
        )
    for name in ("STANDBY", "P_MULTI", "PIX_STILL", "PIX_MJ", "GET_MODE"):
        result = execute(
            image,
            0x801F5B3C,
            ram=[(0x802E18F8, 212)],
            data=[(0x802E1918, b"a"), (0x802E1940, name.encode())],
            stops=(0x801F62B4,),
        )
        assert result["registers"]["a1"] == "0x0"
        branch = next(
            int(pc, 16) for pc in result["recent"] if 0x801F5C8C <= int(pc, 16) < 0x801F5D34
        )
        evidence["workarounds"].update(result["workarounds"])
        evidence["constant_zero"].append(
            dict(
                name=name, target=hex(branch), value=result["registers"]["a1"], stop=result["stop"]
            )
        )
    return evidence


def payload():
    image = Image()
    payload = image.data[512:]
    (service_sum,) = struct.unpack_from("<I", image.data, 24)
    assert service_sum == (~sum(payload) & 0xFFFFFFFF)
    # Use a short excerpt to test the arithmetic only. No DAT header or flash image.
    sample = image.read(0x8008D000, 32)
    expected = ~sum(sample) & 0xFFFFFFFF
    inputs = bytes(x ^ 255 for x in sample)
    buf, metadata = 0xA05D0400, 0x802D359C
    ram = [(buf, len(sample)), (metadata, 132)]
    data = [
        (buf, inputs),
        (metadata + 0x4C, struct.pack("<I", expected)),
        (metadata + 0x80, struct.pack("<I", len(sample))),
    ]
    # First byte runs in the original prologue. A task delay occurs at index zero.
    first = execute(
        image,
        0x801CD754,
        args=[buf, metadata],
        ram=ram,
        data=data,
        reads=[(buf, len(sample))],
        stops=(0x8016E6BC,),
    )
    interim = bytes.fromhex(first["readback"][0])
    assert interim == sample[:1] + inputs[1:]
    assert first["registers"]["ra"] == "0xffffffff801cd7bc"

    results = {}
    workarounds = dict(first["workarounds"])
    for name, value in (("matching", expected), ("mismatch", expected ^ 1)):
        staged = [data[0], (metadata + 0x4C, struct.pack("<I", value)), data[2]]
        row = execute(
            image,
            0x801CD754,
            args=[buf, metadata],
            ram=ram,
            data=staged,
            reads=[(buf, len(sample))],
            payload_delay=True,
        )
        assert bytes.fromhex(row["readback"][0]) == sample
        results[name] = int(row["registers"]["v0"], 16)
        workarounds.update(row["workarounds"])
    assert results == {"matching": 0, "mismatch": 5}
    return dict(
        package=DIGEST,
        live=False,
        service_sum_matches=True,
        results=results,
        workarounds=workarounds,
        substitutions=row["substitutions"],
        scope="32 bytes of application code in RAM, no update or flash",
    )


def identity(serial):
    """Native model fragment using a synthetic serial and version in both buffers."""
    if serial not in (b"Y-741", b"Y-742"):
        raise ValueError("Unqualified synthetic serial")
    image = Image()
    state = bytearray(image.read(0x80262830, 0x300))
    state[0x11B:0x120] = serial
    state[0x1BC:0x1BF] = bytes((1, 0x54, 0))
    result = execute(
        image,
        0x80139CF4,
        ram=[(0x802AF370, 0x300), (0x802D3000, 4096), (0x802F5090, 64)],
        data=[(0x802AF370, bytes(state)), (0x802D34A8, struct.pack("<I", 0x802F5090))],
        reads=[(0x802F5090, 6)],
        stops=(0x80139EC8,),
    )
    return bytes.fromhex(result["readback"][0])


def thresholds():
    """Run the four original still-context comparisons around ISO code seven."""
    image = Image()
    rows = {}
    for current, previous in ((5, 6), (6, 7), (7, 6), (7, 7)):
        row = execute(
            image,
            0x80174CA0,
            ram=[(0x802D7E64, 4), (0x802D83D8, 4)],
            data=[
                (0x802D7E64, struct.pack("<I", current)),
                (0x802D83D8, struct.pack("<I", previous)),
            ],
        )
        assert int(row["registers"]["v0"], 16) == int((current < 7) == (previous < 7))
        rows[f"{current}-{previous}"] = row
    return rows
