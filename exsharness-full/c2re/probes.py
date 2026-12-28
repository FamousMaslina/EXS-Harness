"""Small native CPU probes; optional failures are capabilities, never hidden."""
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.sparc import AlignmentError, Boundaries, ExecutionError, new_cpu, registers, run_native_to_nop
from unicorn import UC_PROT_READ, UC_PROT_EXEC, UcError, UC_QUERY_TIMEOUT
from unicorn import sparc_const as r

BASE = 0x10000
END = BASE + 0x100


def machine(words):
    cpu = new_cpu()
    cpu.mem_map(BASE, 0x1000)
    cpu.mem_write(BASE, b"".join(w.to_bytes(4, "big") for w in words))
    cpu.mem_write(END, bytes.fromhex("01000000"))
    cpu.mem_protect(BASE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(0x200000, 0x2000)
    cpu.mem_write(0x200000, bytes.fromhex("12345678"))
    cpu.reg_write(r.UC_SPARC_REG_SP, 0x201F80)
    return cpu


def native_probe(name, words, end, setup, expected, required, mode="hook_and_count"):
    cpu = machine(words)
    for reg, value in setup.items():
        cpu.reg_write(reg, value)
    result = {"name": name, "required": required, "mode": mode,
              "words": [f"{word:08x}" for word in words], "end": hex(end)}
    try:
        if mode == "hook_and_count":
            Boundaries(cpu, [end]).run(BASE, count=100, timeout_us=100_000)
        else:
            cpu.emu_start(BASE, end, count=100 if mode == "count_only" else 0, timeout=100_000)
            if cpu.query(UC_QUERY_TIMEOUT) or cpu.reg_read(r.UC_SPARC_REG_PC) not in (end, end + 4):
                raise ExecutionError("Direct end not reached, or watchdog expired")
        actual = {reg: cpu.reg_read(reg) for reg in expected}
        result["matches_expected"] = actual == expected and name != "unaligned_word_load"
        result["observation"] = "completed" if result["matches_expected"] else "register_mismatch"
    except AlignmentError as exc:
        result.update(matches_expected=name == "unaligned_word_load",
                      observation="rejected_by_alignment_guard", diagnostic=str(exc))
    except (ExecutionError, UcError) as exc:
        result.update(matches_expected=False, observation="engine_fault_or_limit", diagnostic=str(exc))
    result["registers"] = registers(cpu)
    return result


def window_depth_probes():
    """Independent SAVE/RESTORE controls: never equate end PC with success.

    No PSR/WIM APIs, instruction hooks or register-window substitutions.
    Failures past the required shallow controls remain explicit capability gaps.
    """
    results = []
    for depth in (1, 4, 7, 8, 9, 12):
        words = [0x9DE3BFA0] * depth + [0x81E80000] * depth + [0x81C3E008, 0x01000000]
        cpu = machine(words)
        cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
        result = {"depth": depth, "required": depth <= 7, "words": [f"{w:08x}" for w in words],
                  "mode": "no_instruction_hooks", "expected_sp": "0x201f80"}
        try:
            run_native_to_nop(cpu, BASE, END)
            result.update(matches_expected=True, observation="completed_with_preserved_stack")
        except ExecutionError as exc:
            result.update(matches_expected=False, observation="unsupported_depth_or_corruption", diagnostic=str(exc))
        result["registers"] = registers(cpu)
        results.append(result)
    return results


def late_hook_probe():
    from unicorn import UC_HOOK_BLOCK
    cpu = machine([0x81C3E008, 0x90022001])
    cpu.reg_write(r.UC_SPARC_REG_O7, END - 8)
    run_native_to_nop(cpu, BASE, END)
    seen = []
    handle = cpu.hook_add(UC_HOOK_BLOCK, lambda _, pc, *_args: seen.append(pc),
                          begin=BASE, end=BASE)
    run_native_to_nop(cpu, BASE, END)
    cpu.hook_del(handle)
    run_native_to_nop(cpu, BASE, END)
    if seen != [BASE] or cpu.reg_read(r.UC_SPARC_REG_O0) != 3:
        raise ExecutionError("SPARC late execution hook: observer or delayed increment mismatch")
    return cpu.workarounds


def run_probes():
    nop = 0x01000000
    cases = [
        ("direct_call_and_delay", [0x40000004, 0x90102001, nop, nop, nop], BASE + 16,
         {}, {r.UC_SPARC_REG_O7: BASE, r.UC_SPARC_REG_O0: 1}, True),
        ("branch_delay", [0x10800004, 0x90102001, nop, nop, nop], BASE + 16,
         {}, {r.UC_SPARC_REG_O0: 1}, True),
        ("branch_annul", [0x30800004, 0x90102001, nop, nop, nop], BASE + 16,
         {}, {r.UC_SPARC_REG_O0: 0}, True),
        ("conditional_annul_not_taken", [0x80A22001, 0x22800004, 0x90102001, 0x90102002, nop, nop], BASE + 16,
         {}, {r.UC_SPARC_REG_O0: 2}, True),
        ("save_restore", [0x9DE3BFA0, 0xB0102007, 0x81E80000, 0x92102009, nop], BASE + 16,
         {}, {r.UC_SPARC_REG_O0: 7, r.UC_SPARC_REG_O1: 9, r.UC_SPARC_REG_SP: 0x201F80}, True),
        ("big_endian_word_load", [0xD0024000, nop], BASE + 4,
         {r.UC_SPARC_REG_O1: 0x200000}, {r.UC_SPARC_REG_O0: 0x12345678}, True),
        ("unaligned_word_load", [0xD0024000, nop], BASE + 4,
         {r.UC_SPARC_REG_O1: 0x200001}, {}, True),
        ("native_retl", [0x81C3E008, 0x90022001], END,
         {r.UC_SPARC_REG_O7: END - 8, r.UC_SPARC_REG_O0: 5}, {r.UC_SPARC_REG_O0: 6}, False),
        ("native_ret_restore", [0x9DE3BFA0, 0xB0102007, 0x81C7E008, 0x91EE0000], END,
         {r.UC_SPARC_REG_O7: END - 8}, {r.UC_SPARC_REG_O0: 7, r.UC_SPARC_REG_SP: 0x201F80}, False),
        ("native_jmpl_o7_alias", [0x9FC3C000, 0x90102009], END,
         {r.UC_SPARC_REG_O7: END}, {r.UC_SPARC_REG_O7: BASE, r.UC_SPARC_REG_O0: 9}, False),
        ("divscc_decode_only", [0x94EA000D, nop], BASE + 4,
         {r.UC_SPARC_REG_O0: 10, r.UC_SPARC_REG_O1: 2}, {}, False),
    ]
    observations = [native_probe(*case) for case in cases]
    # Distinguish an instrumentation artifact from an unsupported instruction.
    # A direct end may report the PC after its NOP; that policy must never be
    # applied to the pre-instruction Boundaries runner.
    for case in cases:
        if case[0] in ("native_retl", "native_ret_restore", "native_jmpl_o7_alias", "divscc_decode_only"):
            for mode in ("count_only", "no_instruction_hooks"):
                required = mode == "no_instruction_hooks" and case[0] != "divscc_decode_only"
                observations.append(native_probe(*case[:-1], required=required, mode=mode))
    windows = window_depth_probes()
    return {"contract_passed": all(x["matches_expected"] for x in [*observations, *windows] if x["required"]),
            "cpu_model": "FUJITSU_MB86904 (Unicorn model 0), not MB86833",
            "observations": observations,
            "window_depth_controls": windows,
            "workarounds": late_hook_probe(),
            "alignment_policy": "Abort on observed unaligned guest data access. Discard CPU state after failure.",
            "unvalidated": ["guest alignment trap delivery", "MB86833 ASIs", "WIM/overflow/underflow", "interrupts", "cache", "ASIC", "physical memory decode"]}


if __name__ == "__main__":
    print(json.dumps(run_probes(), indent=2))
