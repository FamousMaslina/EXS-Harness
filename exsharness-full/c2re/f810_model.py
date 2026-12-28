"""Paired synthetic serial/EVR identity controls and page 88 display boundary."""

import struct
from .f810 import STACK
from .f810_confirm import Probe, PROBE
from .f810_xd import checked_source, execute, sha, U32, UI


def models():
    image = checked_source()
    alternate = PROBE[:4] + b"0742" + PROBE[8:]
    assert len(alternate) == 132 and [i for i in range(132) if alternate[i] != PROBE[i]] == [7]
    result = dict(stock=sha(image.data), original=sha(PROBE), alternate=sha(alternate), cases=[])
    for serial, tag in [(b"Y-741", b"0741"), (b"Y-742", b"0742")]:
        state = bytearray(image.read(0x80262830, 0x300))
        state[0x11B:0x120] = serial
        state[0x1BC:0x1BF] = b"\x01\x54\x00"
        ident = execute(
            image,
            0x80139CF4,
            ram=[(0x802AF370, 0x300), (0x802D3000, 4096), (0x802F5090, 64)],
            data=[(0x802AF370, bytes(state)), (0x802D34A8, U32(0x802F5090))],
            reads=[(0x802F5090, 6)],
            stops=(0x80139EC8,),
        )
        identity = bytes.fromhex(ident["readback"][0])
        assert identity[2:] == tag
        for data, ac in [
            (PROBE, False),
            (PROBE, True),
            (alternate, True),
            (None, True),
            (U32(3) + PROBE[4:], True),
        ]:
            m = Probe(image, data)
            m.put(0x802F5090, identity)
            m.put(0x802AF370, bytes(state))
            m.start(adapter=ac)
            assert m.render(0x601)["versions"] == [":VER. 1.00"]
            column = m.send(3)
            code = m.events[-2][1]
            expected = (
                "0x604"
                if not ac
                else "0x603"
                if not data
                else "0x606"
                if data[0] or data[4:8] != tag
                else "0x608"
            )
            assert code == expected and not m.seen and not m.queue
            status = m.word(UI + 96)
            if code == "0x608":
                assert column == 3 and m.render(0x608)["versions"] == [":VER. 1.00", ":VER. 1.01"]
                assert m.send(3) == 8 and m.events[-2] == ["ui", "0x602"]
            else:
                assert column == 8
            m.verify_untouched()
            result["cases"].append(
                dict(
                    serial=serial.decode(),
                    derived=tag.decode(),
                    ac=ac,
                    header=data[:8].hex() if data else None,
                    status=status,
                    screen=code,
                    trace=m.trace,
                    erases=m.nor.erases,
                    programs=dict(m.nor.program),
                )
            )
    result["offline_only"] = []
    for data, error in [(alternate, 3), (alternate + b"X", 5)]:
        m = Probe(image, data)
        assert identity[2:] == b"0742"
        m.put(0x802F5090, identity)
        m.put(0x802AF370, bytes(state))
        m.start(adapter=True)
        for key, column in [(3, 3), (6, 4), (3, 5), (3, 6)]:
            assert m.send(key) == column
            m.verify_untouched()
        m.pump()
        assert m.word(UI + 96) == error
        assert m.send(0x102E, 0x1121) == 8 and m.events[-2] == ["ui", "0x607"]
        m.verify_untouched()
        result["offline_only"].append(
            dict(
                size=len(data),
                error=error,
                screen="0x607",
                erases=m.nor.erases,
                programs=dict(m.nor.program),
            )
        )
    result["workarounds"] = dict(m.workarounds)
    result["physical"] = False
    return result


def display():
    image = checked_source()
    result = dict(stock=sha(image.data), date=[], versions=[])
    for i in range(6):
        fields = [2040, 2, 29, 23, 59]
        if i:
            fields[i - 1] -= 1
        test = execute(
            image,
            0x8025CB98,
            ram=[(0x802F5FA0, 6)],
            data=[(0x802F5FA0, struct.pack("<HBBBB", *fields))],
        )
        ok = int(test["registers"]["v0"], 16)
        assert ok == int(i == 0)
        result["date"].append([fields, ok])
    assert image.read(0x8029598C + 0x1C * 4, 4) == U32(0x802042A8)
    for flag, public in [(0, "1.00"), (255, "1.54")]:
        state = bytearray(image.read(0x80262830, 0x300))
        state[0x1BC:0x1BF] = bytes([1, 0x54, flag])
        ident = execute(
            image,
            0x80139CF4,
            ram=[(0x802AF370, 0x300), (0x802D3000, 4096), (0x802F5090, 64)],
            data=[(0x802AF370, bytes(state)), (0x802D34A8, U32(0x802F5090))],
            reads=[(0x802F5090, 6)],
            stops=(0x80139EC8,),
        )
        raw = bytes.fromhex(ident["readback"][0])
        assert raw == b"\x01\x540741"
        bind = execute(
            image,
            0x801F990C,
            ram=[(0x802F0000, 0x6000)],
            data=[(0x802F2BF0 + 0x3C, U32(0x802F5090)), (0x802F5090, raw)],
            reads=[(0x802F4344, 4)],
        )
        pointer = bytes.fromhex(bind["readback"][0])
        assert pointer == U32(0x802F5090)
        display = execute(
            image,
            0x802042A8,
            ram=[(0x802F0000, 0x6000)],
            data=[(0x802F4344, pointer), (0x802F5090, raw)],
            reads=[(STACK - 0x38 + 0x20, 5)],
            stops=(0x80204354,),
        )
        text = bytes.fromhex(display["readback"][0]).rstrip(b"\0").decode()
        assert text == "1.54", text
        m = Probe(image, None)
        m.put(0x802AF370, bytes(state))
        m.put(0x802F5090, raw)
        m.start(adapter=True)
        opening = m.render(0x601)["versions"]
        assert opening == [":VER. " + public], opening
        route = execute(image, 0x801F66E0, args=(0x901, 0), stops=(0x801F70E8,))
        message = route["registers"]["a0"]
        assert int(message, 16) == 0xC41C, message
        m.verify_untouched()
        result["versions"].append(dict(flag=flag, update=opening, manual=text, message=message))
    result["workarounds"] = dict(m.workarounds)
    result["physical"] = False
    return result
