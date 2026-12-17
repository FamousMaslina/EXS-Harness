"""Stock foreground and palette controls, with explicit peripheral substitutes."""
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.firmware import load_firmware
from c2re.integration import NEUTRAL_PALETTE, require_completion
from c2re.sparc import NativeBlocks, new_cpu, run_native_to_nop
from unicorn import UC_PROT_READ, UC_PROT_EXEC, UC_HOOK_MEM_WRITE, sparc_const as r

SENTINEL = 0x200000
STACK = 0x17FF320
FRAME = 0x17FF3C0


def stock_cpu(fw):
    cpu = new_cpu()
    length = (len(fw.payload) + 4095) & ~4095
    cpu.mem_map(0x10000, length)
    cpu.mem_write(0x10000, fw.payload)
    cpu.mem_protect(0x10000, length, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(0x1000000, 0x800000)
    cpu.mem_map(SENTINEL, 4096)
    cpu.mem_write(SENTINEL, bytes.fromhex("01000000") * 2)
    cpu.mem_protect(SENTINEL, 4096, UC_PROT_READ | UC_PROT_EXEC)
    cpu.reg_write(r.UC_SPARC_REG_SP, STACK)
    cpu.reg_write(r.UC_SPARC_REG_O7, SENTINEL - 8)
    return cpu


def stock_foreground(*, timeout=False, failed_receiver=False, branch=0, override=0):
    """Global main-loop slice through original receiver and completion.

    failed_receiver is a deliberately declared negative control: a ready key
    whose receiver incorrectly returns zero, as the pre-V1.4.2 local oracle
    required. The original receiver executes fully in the positive controls.
    """
    fw = load_firmware("global")
    cpu = stock_cpu(fw)
    def word(address, value):
        cpu.mem_write(address, value.to_bytes(4, "big"))
    for address, value in ((0x17EF3AC, 0x4567), (0x17EF324, 0x89),
                           (0x17EFC40, 0x12), (0x17E3100, 1), (0x17DD84C, 1)):
        word(address, value)
    for address, value in ((0x17F0718, 1), (0x17F071A, 0), (0x17F071C, 0),
                           (0x17F0716, 0), (0x17F0722, int(timeout)), (0x17E1CF6, 1)):
        cpu.mem_write(address, value.to_bytes(2, "big"))
    cpu.mem_write(0x17E1CF8, b"\xe1")
    cpu.mem_write(0x17F07D9, bytes((branch,)))
    cpu.mem_write(0x17F0868, bytes((override,)))
    cpu.mem_write(FRAME - 16, b"\xa5" * 16)
    cpu.reg_write(r.UC_SPARC_REG_FP, FRAME)
    services = (0x2C5E8, 0x2C598, 0x2BFC4, 0x2A51C, 0xB6BC8, 0x8E62C)
    stops = (*services, 0x9AD00, *((0x29368,) if failed_receiver else ()))
    runner = NativeBlocks(cpu, stops, SENTINEL)
    events = []
    entry = 0x9ADF8
    try:
        for _ in range(32):
            hit = runner.run(entry)
            if hit == 0x9AD00:
                break
            if hit == SENTINEL:
                raise AssertionError("Foreground returned before loop completion boundary")
            args = [cpu.reg_read(getattr(r, f"UC_SPARC_REG_O{i}")) for i in range(4)]
            events.append((hit, args))
            # The receiver substitute exists only in the negative control.
            # Mask/unmask, outgoing services, handler and delay remain declared.
            cpu.reg_write(r.UC_SPARC_REG_O0, 0)
            entry = cpu.reg_read(r.UC_SPARC_REG_O7) + 8
        else:
            raise AssertionError("Foreground boundary budget exhausted")
        if not failed_receiver:
            if bytes(cpu.mem_read(0x17F0718, 2)) != b"\0\0":
                raise AssertionError("Original receiver did not clear packet ready")
            if not timeout and bytes(cpu.mem_read(FRAME - 16, 4)) != b"\0\0\x0e\x01":
                raise AssertionError("Original receiver changed class/key bytes")
        return events
    finally:
        runner.close()


def stock_palette():
    fw = load_firmware("global")
    cpu = stock_cpu(fw)
    cpu.mem_map(0xA00000, 4096)
    writes = []
    hook = cpu.hook_add(UC_HOOK_MEM_WRITE,
                        lambda _c, _a, address, size, value, _d: writes.append((address, size, value)),
                        begin=0xA00000, end=0xA00FFF)
    cpu.reg_write(r.UC_SPARC_REG_O0, 0)
    run_native_to_nop(cpu, 0x6CDD0, SENTINEL)
    cpu.hook_del(hook)
    result = {}
    for index, expected in NEUTRAL_PALETTE.items():
        addresses = [0xA00430 + 4 * (index - 1) + offset for offset in (0, 0x20, 0x40)]
        actual = tuple(int.from_bytes(cpu.mem_read(a, 4), "big") for a in addresses)
        if actual != expected or any((a, 4, v) not in writes for a, v in zip(addresses, expected)):
            raise AssertionError(f"Native palette differs at index {index}: {actual}")
        result[str(index)] = actual
    return {"triplets": result, "writes": writes,
            "scope": "native setup/setter; mapped register backing; no LCD scanout or calibrated color"}


def check():
    cases = []
    for branch, override, control, modes in ((0, 0, True, (1, 0)), (1, 0, False, (4,)),
                                              (2, 0, False, (7,)), (1, 1, True, (1, 0))):
        events = stock_foreground(branch=branch, override=override)
        require_completion(events, control=control, modes=modes)
        cases.append({"branch": branch, "override": override, "events": events})
    require_completion(stock_foreground(timeout=True), ready=False)
    negative = stock_foreground(failed_receiver=True)
    try:
        require_completion(negative)
    except AssertionError:
        pass
    else:
        raise AssertionError("Incorrect zero-return receiver control escaped completion oracle")
    return {"status": "passed", "stock": load_firmware("global").identity(), "completion": cases,
            "timeout": "original receiver timeout observed", "negative_control": "missing completion rejected",
            "palette": stock_palette(),
            "substitutions": ["MCU mask/unmask", "outgoing MCU services", "class-E handler", "delay"],
            "scope": "foreground service ordering and native palette writes; no MCU firmware or elapsed uptime"}


if __name__ == "__main__":
    print(json.dumps(check()))
