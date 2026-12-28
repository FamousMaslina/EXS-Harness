"""C-2 native saved-row validation and marker read, synthetic transfer service.

One host-supplied row. No discovery, card writes or real media timing.
"""

import unicorn as uc
from .c2_sdk import Replay, DATA, TAG, zero


# Same host parity construction as Full smartmedia.ecc.
def ecc(data):
    """Independent SmartMedia parity oracle; second half is stored first in OOB."""
    if len(data) != 256:
        raise ValueError("ECC requires 256 bytes")
    rows = columns = 0
    for index, value in enumerate(data):
        columns ^= value
        if value.bit_count() & 1:
            rows ^= sum(1 << (2 * bit + ((index >> bit) & 1)) for bit in range(8))
    parity = 0
    for bit in range(8):
        if columns & (1 << bit):
            parity ^= sum(1 << (2 * j + ((bit >> j) & 1)) for j in range(3)) << 2
    return bytes((255 ^ (rows & 255), 255 ^ (rows >> 8), 255 ^ parity))


def check(fw, geometry, marker, valid=True, observe=True):
    if geometry not in (1, 2) or marker not in (None, 0, 1):
        raise ValueError("Expected one 528-byte or two split transfers and marker half 0 or 1")
    t = Replay(fw)
    c = t.c
    scratch = DATA + 0x400
    row = 0x124  # artificial even row, exercise both address bytes
    t.put(0x17E1C80, scratch, 4)
    t.put(0x17E1CC0, DATA, 4)
    t.put(0x17F07A7, geometry)
    t.put(0x17F07AA, 4)
    t.put(0x17F07A8, 1)
    t.put(0x17F079F, 1)
    t.put(0x17F0704, 0x400, 2)
    t.put(0x17F07B4, row & 255)
    t.put(0x17F07B5, row >> 8)
    t.put(0x17F07B1, 0xEEEE, 2)
    c.mem_map(0xA00000, 4096, 3)
    t.put(0xA009B8, 0x80, 4)
    accesses = []

    def mmio(cpu, access, addr, size, value, _):
        if size != 4 or addr not in (0xA009B8, 0xA00930):
            raise RuntimeError(f"Unknown CIS register {addr:#x}/{size}")
        accesses.append((access, addr, size, value if access == uc.UC_MEM_WRITE else None))

    if observe:
        c.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, mmio, begin=0xA00000, end=0xA00FFF)

    prefix = bytes.fromhex("0103d901ff1802df0120")
    page = bytearray(b"\xff" * 528)
    if valid:
        page[:10] = prefix
    if marker is not None:
        i = 0x59 + marker * 256
        page[i : i + 12] = b"OLYMPUS SDK "
    page[0x20D:0x210] = ecc(page[:256])
    page[0x208:0x20B] = ecc(page[256:512])
    chunks = [(0, 528)] if geometry == 1 else [(0, 256), (512, 8), (256, 256), (520, 8)]
    reads = []
    dest = scratch

    def transfer(ptr, size, *_):
        pos = len(reads) % len(chunks)
        offset, length = chunks[pos]
        assert (ptr, size) == (dest + offset, length)
        address = t.get(0x17F07B4) + (t.get(0x17F07B5) << 8)
        assert address == row
        if dest == DATA:
            assert t.get(0x17E1CB4) == 0xF1 and t.get(0x17E1CBC, 4) == row // geometry
        reads.append([address, offset, size])
        c.mem_write(ptr, bytes(page[offset : offset + size]))
        return 0

    stubs = {0x15CE8: zero, 0x15E10: zero, 0x15F78: transfer}
    rc = t.call(0x16A4C, stubs=stubs)
    assert t.read(scratch, 528) == bytes(page) and reads == [[row, *ch] for ch in chunks]
    saved = t.read(0x17F07B1, 2)
    evidence = dict(
        geometry=geometry,
        marker_half=marker,
        prefix=valid,
        validation=rc,
        saved_le=saved.hex(),
        transfers=reads,
    )
    if not valid:
        assert rc == 1 and saved == b"\xee\xee" and not accesses
        return evidence
    assert rc == 0 and int.from_bytes(saved, "little") == row
    dest = DATA
    assert t.call(0x1F148, (0,), stubs) == 0
    assert t.read(DATA, 528) == bytes(page) and len(reads) == 2 * len(chunks)
    assert t.get(0xA009B8, 4) == 0x80 and t.get(0xA00930, 4) == 1
    if observe:
        assert accesses == [
            (uc.UC_MEM_READ, 0xA009B8, 4, None),
            (uc.UC_MEM_WRITE, 0xA009B8, 4, 0x81),
            (uc.UC_MEM_WRITE, 0xA00930, 4, 1),
            (uc.UC_MEM_READ, 0xA009B8, 4, None),
            (uc.UC_MEM_WRITE, 0xA009B8, 4, 0x80),
        ], accesses
    tag = t.read(TAG, 3).rstrip(b"\0").decode()
    assert tag == ("" if marker is None else "SDK")
    return dict(**evidence, request=row // geometry, parsed=tag)
