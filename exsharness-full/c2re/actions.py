"""Stock service-action control flow, distinct from imaging device fixtures.

No live USB is used. The IC301 preflight and byte-ACK transport are declared
helper substitutions; all dispatch, RAM queue stores and returns are native.
Playback dispatch stops before the image-lookup/step helper.
"""
from struct import pack, unpack
from unicorn import sparc_const as r
from .board import C2Board
from .nand import ReadOnlyNand
from .sparc import NativeBlocks


def action_board(fw):
    board = C2Board(fw, ReadOnlyNand(bytes(528)))
    board.initialize_storage_fixture()
    return board


def word(board, address, value=None):
    if value is not None:
        board.cpu.mem_write(address, pack(">I", value))
    return unpack(">I", board.cpu.mem_read(address, 4))[0]


def playback_profile(fw):
    # Read each CALL from the pinned image. These regional functions have
    # different shifts; never apply a global Japan/Global address delta.
    expected = {
        "global": {"display": 0x6D334, "setup": 0x14E90, "lookup": 0x9808C,
                   "step": 0x9812C, "alternate_step": 0x98544},
        "japan": {"display": 0x6D1C4, "setup": 0x14E90, "lookup": 0x97F54,
                  "step": 0x97FF4, "alternate_step": 0x9840C}}
    sites = {"display": 0x34E44, "setup": 0x34E60, "lookup": 0x34E70,
             "step": 0x35004, "alternate_step": 0x34FEC}
    bindings = {}
    for role, site in sites.items():
        raw = fw.read(site, 4)
        instruction = int.from_bytes(raw, "big")
        displacement = (instruction & 0x3FFFFFFF) << 2
        if displacement & 0x80000000:
            displacement -= 0x100000000
        target = (site + displacement) & 0xFFFFFFFF
        if instruction >> 30 != 1 or target != expected[fw.region][role]:
            raise ValueError(f"Unexpected stock playback CALL at {site:#x}")
        fw.offset(target, 8)
        bindings[role] = {"call_site": hex(site), "bytes": raw.hex(), "target": hex(target)}
    return expected[fw.region], bindings


def run(board, entry, args, *, stubs, stops=()):
    original_entry = entry
    cpu = board.cpu
    cpu.reg_write(r.UC_SPARC_REG_SP, board.STACK)
    cpu.reg_write(r.UC_SPARC_REG_O7, board.SENTINEL - 8)
    for i, value in enumerate(args):
        cpu.reg_write(getattr(r, f"UC_SPARC_REG_O{i}"), value)
    runner = NativeBlocks(cpu, (*stubs, *stops), board.SENTINEL)
    try:
        for _ in range(24):
            hit = board.run_blocks(runner, entry)
            if hit == board.SENTINEL or hit in stops:
                return {"entry": hex(original_entry), "stop": hex(hit),
                        "o0": cpu.reg_read(r.UC_SPARC_REG_O0),
                        "o1": cpu.reg_read(r.UC_SPARC_REG_O1),
                        "substitutions": list(board.substitutions),
                        "execution": "native blocks; no instruction hooks/counting or return shims"}
            reason, value = stubs[hit]
            board.substitutions.append({"entry": hex(hit), "reason": reason,
                                        "result": value, "caller": hex(cpu.reg_read(r.UC_SPARC_REG_O7))})
            entry = cpu.reg_read(r.UC_SPARC_REG_O7) + 8
            cpu.reg_write(r.UC_SPARC_REG_O0, value)
        raise RuntimeError("Stock action exceeded helper-resumption budget")
    finally:
        runner.close()


def queue_capture(fw, *, busy=False, pending=1):
    board = action_board(fw)
    cpu = board.cpu
    cpu.mem_write(0x17F07C4, bytes([int(busy)]))
    word(board, 0x17DD800, pending)
    word(board, 0x17E1DA0, 2)
    word(board, 0x17E2EBC, 0xC2)
    stubs = {0x29A2C: ("IC301 preflight; MCU serial exchange unmodeled", 0),
             0x2CA18: ("ACK transport; no USB/serial device", 0),
             0x37ADC: ("one-byte reply transport; no USB/serial device", 0),
             0x2A51C: ("controller mode request; physical MCU unmodeled", 0)}
    record = run(board, 0x2D7C0, (2, 0), stubs=stubs)
    queued = word(board, 0x17E2EC0)
    if queued != int(not busy and pending != 0):
        raise RuntimeError("Stock capture queue differs from independent state expectation")
    record.update(request="02 02", busy=busy, pending=pending, queued=bool(queued),
                  mode_override=word(board, 0x17DD7CC),
                  transferred_state=word(board, 0x17DD80C),
                  scope="request queue only; foreground exposure/sensor/JPEG/card-save not executed")
    return record


def select_playback(fw, *, index=1, selector=3, alternate=False):
    if not 1 <= index <= 0x7FFFFFFF or selector not in (3, 7, 8):
        raise ValueError("Positive one-based index and playback selector 3, 7 or 8 required")
    board = action_board(fw)
    word(board, 0x17DC028, index)
    word(board, 0x17DD84C, 0x2D)
    board.cpu.mem_write(0x17F078D, bytes([int(alternate)]))
    queued = run(board, 0x2D7C0, (8, selector), stubs={
        0x29A2C: ("IC301 preflight; MCU exchange unmodeled", 0),
        0x2CA18: ("ACK transport; no USB/serial device", 0)})
    if word(board, 0x17DC02C) != selector + 1:
        raise RuntimeError("Stock playback request did not queue selector+1")
    board.substitutions.clear()
    profile, bindings = playback_profile(fw)
    stopped = run(board, 0x34D64, (selector,), stubs={
        profile["display"]: ("display preparation side effects unmodeled", 0),
        profile["setup"]: ("ASIC/CPU mode setup and ASI operations unmodeled", 0)},
        stops=(profile["lookup"], profile["step"], profile["alternate_step"]))
    expected = profile["lookup"] if selector == 3 else profile["alternate_step" if alternate else "step"]
    expected_arg = index - 1 if selector == 3 else selector - 7
    if stopped["stop"] != hex(expected) or stopped["o0"] != expected_arg:
        raise RuntimeError("Stock playback selection differs from index/direction oracle")
    return {"request": "02 08", "selector": selector, "one_based_index": index,
            "queue": queued, "worker": stopped, "regional_calls": bindings,
            "scope": "stops before native lookup/step; filesystem/JPEG/LCD scanout unmodeled"}
