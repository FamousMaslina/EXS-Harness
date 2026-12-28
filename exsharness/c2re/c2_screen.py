"""Global C-2 stock drawing on a synthetic plane. No physical display."""

from struct import unpack, iter_unpack
from hashlib import sha256
from unicorn import UC_HOOK_MEM_WRITE, sparc_const as r
from .c2_sdk import SP, END
from .firmware import load_firmware
from .sparc import Boundaries, NativeBlocks, new_cpu

F = 0x1000000
N = 44160
SEL = 0x17DD8C9
IDX = 0x17DD897


def pixels(data):
    return bytes((x >> shift) & 7 for (x,) in iter_unpack(">H", data) for shift in (12, 9, 6, 3, 0))


def _format_number(fw, n):
    # Isolate the deep formatter on a fresh CPU, preserving all caller windows.
    c = new_cpu()
    c.mem_map(fw.base, 0xE8000, 5)
    c.mem_write(fw.base, fw.payload)
    c.mem_map(END, 4096, 5)
    c.mem_write(END, b"\x01\0\0\0" * 2)
    c.mem_map(0x1FE000, 0x4000, 3)
    c.mem_map(0x17DC000, 0x24000, 3)
    for a in (0xF7EF8, 0xF7F04, 0xF7F10):
        dst, src, size = unpack(">III", fw.read(a, 12))
        c.mem_write(dst, fw.read(src, size) if src else bytes(size))
    c.reg_write(r.UC_SPARC_REG_SP, SP)
    c.reg_write(r.UC_SPARC_REG_O7, END - 8)
    c.reg_write(r.UC_SPARC_REG_O0, 0x201F00)
    c.reg_write(r.UC_SPARC_REG_O1, 0xF4E18)
    c.reg_write(r.UC_SPARC_REG_O2, 0x201F80)
    c.mem_write(0x201F80, n.to_bytes(4, "big"))
    runner = NativeBlocks(c, [0xDD564, 0xDD45C], END)
    pc = 0xD9D98
    try:
        for _ in range(10):
            hit = runner.run(pc)
            a = c.reg_read(r.UC_SPARC_REG_O0)
            if hit == END:
                runner.check_stack(SP)
                assert a == 3
                buf = bytes(c.mem_read(0x201F00, 4))
                assert buf == str(n).encode() + b"\x00"
                return buf
            assert 0 <= a <= 400 and c.reg_read(r.UC_SPARC_REG_O1) == 10
            c.reg_write(r.UC_SPARC_REG_O0, a % 10 if hit == 0xDD564 else a // 10)
            pc = c.reg_read(r.UC_SPARC_REG_O7) + 8
        raise AssertionError("formatter budget")
    finally:
        runner.close()


def screen(fw, tag):
    """Run the original Global picker with isolated decimal conversion."""
    if fw != load_firmware("global") or tag not in ("PAN", "SDK"):
        raise ValueError("Only Global PAN and SDK display paths are qualified")
    planes = {}
    c = new_cpu()
    c.mem_map(fw.base, 0xE8000, 5)
    c.mem_write(fw.base, fw.payload)
    c.mem_map(END, 4096, 5)
    c.mem_write(END, b"\x01\0\0\0" * 2)
    for a, b in [
        (0x1FE000, 0x4000),
        (F, 0xB000),
        (0x1738000, 0x2000),
        (0x17DC000, 0x24000),
        (0x220000, 4096),
    ]:
        c.mem_map(a, b, 3)
    for a in (0xF7EF8, 0xF7F04, 0xF7F10):
        dst, src, n = unpack(">III", fw.read(a, 12))
        c.mem_write(dst, fw.read(src, n) if src else bytes(n))
    c.mem_write(0x17E1CC0, (0x220000).to_bytes(4, "big"))
    c.mem_write(0x220059, b"OLYMPUS " + tag.encode() + b" ")
    parser = Boundaries(c, [0x1F4B8])
    try:
        assert parser.run(0x1F214, count=1500, timeout_us=500000) == 0x1F4B8
    finally:
        parser.close()
    assert c.mem_read(0x17F0799, 3) == tag.encode()
    c.reg_write(r.UC_SPARC_REG_SP, SP)

    def reg(n):
        return c.reg_read(getattr(r, "UC_SPARC_REG_O" + str(n)))

    def byte(a):
        return c.mem_read(a, 1)[0]

    def u32(a):
        return int.from_bytes(c.mem_read(a, 4), "big")

    def string(a):
        return bytes(c.mem_read(a, 24)).split(b"\0")[0].decode("ascii")

    writes = []

    def record(cpu, access, addr, size, value, _):
        assert size == 2 and addr + size <= F + N
        writes.append(addr - F)

    c.hook_add(UC_HOOK_MEM_WRITE, record, begin=F, end=F + 0xAFFF)
    runner = NativeBlocks(c, [0xDD66C, 0xDD700, 0xD9D98, 0x290B8, 0xB18A8, 0xA7E64], END)
    glyph_text = []

    def text_entry(cpu, pc, size, _):
        glyph_text.append(string(reg(0)))

    from unicorn import UC_HOOK_BLOCK

    c.hook_add(UC_HOOK_BLOCK, text_entry, begin=0x85DA8, end=0x85DA8)
    trace = []
    plane = bytes(N)
    try:
        for i, event in enumerate([0, 11, 11, 11, 11, 10, 10, 10, 10, 11, 0, 15, 11, 11, 10]):
            old = byte(SEL)
            assert old in [0, 5, 2, 4]
            idx = (
                [0, 5, 2, 4].index(old) + ({10: -1, 11: 1}.get(event, 0) if tag == "SDK" else 0)
            ) % 4
            val = [0, 5, 2, 4][idx]
            c.reg_write(r.UC_SPARC_REG_O7, END - 8)
            c.reg_write(r.UC_SPARC_REG_O0, event)
            routed = event in (10, 11)
            c.reg_write(r.UC_SPARC_REG_I0, event)
            start = 0xA7E34 if routed else 0xA66B4
            packets = []
            applied = dict(c.workarounds) if not trace else {}
            glyph_text.clear()
            writes.clear()

            for _ in range(80):
                hit = runner.run(start, timeout_us=500000)
                if hit in (END, 0xB18A8, 0xA7E64):
                    assert hit == (END if not routed else 0xB18A8 if tag == "SDK" else 0xA7E64)
                    break
                start = reg(7) + 8
                if hit == 0xD9D98:
                    number = u32(reg(2))
                    assert (
                        string(reg(1)) == "%03d" and reg(1) == 0xF4E18 and number in (100, 200, 400)
                    )
                    c.mem_write(reg(0), _format_number(fw, number))
                    applied["SPARC register-window"] = (
                        "isolated native decimal formatter with checked stack and bytes"
                    )
                    applied["SPARClite divscc"] = "bounded host decimal quotient/remainder"
                    result = 3
                elif hit == 0x290B8:
                    assert start == 0x2BC70
                    packet = bytes(c.mem_read(reg(0), 8))
                    assert packet[:4] == bytes.fromhex("00040a03") and packet[5] >> 6 == idx
                    packets.append(packet.hex())
                    result = 0
                else:
                    a, b = reg(0), reg(1)
                    assert 0 <= a < 460 and b == (5 if hit in (0xDD66C, 0xDD700) else 10), (a, b)
                    result = a // b if hit in (0xDD66C, 0xDD45C) else a % b
                    applied["SPARClite divscc"] = "bounded host quotient/remainder by 5 or 10"
                c.reg_write(r.UC_SPARC_REG_O0, result)
            else:
                raise AssertionError("resumption limit")
            runner.check_stack(SP)
            assert reg(0) == int(tag == "SDK") and byte(SEL) == val and byte(IDX) == idx
            labels = glyph_text.copy()
            assert len(packets) == int(tag == "SDK")
            frame = bytes(c.mem_read(F, N))
            if tag == "SDK":
                assert writes and labels == ([str([0, 100, 200, 400][idx])] if idx else [])
                if i < 4:
                    planes[idx] = frame
                else:
                    assert frame == planes[idx], (i, idx)
            else:
                assert not writes and plane == frame
            p = pixels(frame)
            trace.append(
                dict(
                    packet=packets,
                    routed=routed,
                    event=event,
                    old=old,
                    selector=val,
                    index=idx,
                    ret=reg(0),
                    labels=labels,
                    writes=len(writes),
                    indices=sorted(set(p)),
                    sha256=sha256(frame).hexdigest(),
                )
            )
            trace[-1]["workarounds"] = applied
    finally:
        runner.close()
    return trace
