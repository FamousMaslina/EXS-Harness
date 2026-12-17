"""Original Olympus JPEG/Exif metadata parser with explicit host file services.

No JPEG entropy decoding or ASIC pixel output is supplied by this module.
File bytes may originate from a custom card's native NAND/ECC reads. The file
cursor/read/seek services are host substitutions; the parser itself is stock.
"""
from hashlib import sha256
import time
from unicorn import sparc_const as r
from .actions import action_board, word
from .firmware import load_firmware
from .sparc import NativeBlocks


def profile(fw):
    entry = {"global": 0xD159C, "japan": 0xD1464}[fw.region]
    reference = load_firmware("global")
    if fw.read(entry, 64) != reference.read(0xD159C, 64):
        raise ValueError("Unexpected native metadata parser prologue")
    bindings = []
    # Check each actual original CALL in each region; its destination is never
    # inferred from a universal cross-image address shift.
    for offset, target in ((0x360, 0x271FC), (0x3F8, 0x44DE4), (0x408, 0x44B70)):
        site = entry + offset
        raw = fw.read(site, 4)
        instruction = int.from_bytes(raw, "big")
        disp = (instruction & 0x3FFFFFFF) << 2
        if disp & 0x80000000:
            disp -= 0x100000000
        if instruction >> 30 != 1 or (site + disp) & 0xFFFFFFFF != target:
            raise ValueError(f"Unexpected native JPEG CALL at {site:#x}")
        bindings.append({"site": hex(site), "bytes": raw.hex(), "target": hex(target)})
    return entry, bindings


def native_metadata(fw, data):
    if not data or len(data) > 16 * 1024 * 1024:
        raise ValueError("Metadata input requires 1..16 MiB")
    entry, bindings = profile(fw)
    board = action_board(fw)
    cpu = board.cpu
    # Explicit directory-entry fixture makes native 0x271fc return the actual
    # file size in its stock little-endian directory format.
    cpu.mem_write(0x17EE11C, b"PHOTO   JPG\x00")
    word(board, 0x17DD9B8, 0x01780000)
    cpu.mem_write(0x0178001C, len(data).to_bytes(4, "little"))
    cpu.reg_write(r.UC_SPARC_REG_SP, board.STACK)
    cpu.reg_write(r.UC_SPARC_REG_O7, board.SENTINEL - 8)
    cpu.reg_write(r.UC_SPARC_REG_O0, 0)
    cursor = 0
    events = []
    started = time.monotonic()
    runner = NativeBlocks(cpu, (0x44B70, 0x44DE4, 0x44F24), board.SENTINEL)
    try:
        for _ in range(12000):
            if time.monotonic() - started > 20:
                raise RuntimeError("Native metadata parser exceeded 20-second watchdog")
            hit = board.run_blocks(runner, entry)
            if hit == board.SENTINEL:
                break
            arg, count = cpu.reg_read(r.UC_SPARC_REG_O0), cpu.reg_read(r.UC_SPARC_REG_O1)
            if hit == 0x44B70:
                if (not 0 < count <= 4096 or cursor + count > len(data)
                        or not board.RAM_BASE <= arg < arg + count <= board.RAM_BASE + board.RAM_SIZE):
                    raise ValueError("Native metadata requested missing file bytes or invalid RAM buffer")
                cpu.mem_write(arg, data[cursor:cursor + count])
                event = {"entry": hex(hit), "service": "host file read", "offset": cursor,
                         "size": count, "destination": hex(arg)}
                cursor += count
            elif hit == 0x44DE4:
                event = {"entry": hex(hit), "service": "host relative seek", "argument": arg}
                cursor += arg if arg < 0x80000000 else arg - 0x100000000
            else:
                event = {"entry": hex(hit), "service": "host absolute seek", "argument": arg}
                cursor = arg
            if not 0 <= cursor <= len(data):
                raise ValueError("Native metadata sought outside input file")
            word(board, 0x17E1CC4, cursor)
            event["cursor_after"] = cursor
            events.append(event)
            cpu.reg_write(r.UC_SPARC_REG_O0, 0)
            entry = cpu.reg_read(r.UC_SPARC_REG_O7) + 8
        else:
            raise RuntimeError("Native metadata exceeded 12000 file-service boundaries")
        fields = bytes(cpu.mem_read(0x17E304C, 28))
        result = {"status": "returned", "entry": hex(profile(fw)[0]), "stop": hex(board.SENTINEL),
                  "main_dimensions": [int.from_bytes(fields[:2], "big"), int.from_bytes(fields[2:4], "big")],
                  "thumbnail_dimensions": [int.from_bytes(fields[26:28], "big"), int.from_bytes(fields[24:26], "big")],
                  "thumbnail_offset": word(board, 0x17E3058),
                  "thumbnail_length": int.from_bytes(cpu.mem_read(0x17E3020, 2), "big"),
                  "stock_type": int.from_bytes(fields[20:22], "big"),
                  "stock_format_byte": cpu.mem_read(0x17E303D, 1)[0],
                  "source_sha256": sha256(data).hexdigest(), "regional_calls": bindings,
                  "file_services": events, "final_cursor": cursor,
                  "scope": "native JPEG/Exif metadata parsing; host file read/seek and directory fixture; no native pixel decode"}
        if board.trace:
            raise AssertionError("Metadata-only parser unexpectedly touched hardware")
        return result
    finally:
        runner.close()
