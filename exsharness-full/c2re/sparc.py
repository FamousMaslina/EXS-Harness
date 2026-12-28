"""Bounded SPARC32 BE execution. Substitutions must be requested explicitly."""
from unicorn import (Uc, UcError, UC_ARCH_SPARC, UC_MODE_SPARC32, UC_ERR_INSN_INVALID,
                     UC_MODE_BIG_ENDIAN, UC_HOOK_CODE, UC_HOOK_BLOCK, UC_QUERY_TIMEOUT,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_ERR_VERSION, uc_version, version_bind)
from unicorn import sparc_const as r

PAGE = 0x1000
CPU_MODEL = r.UC_CPU_SPARC32_FUJITSU_MB86904


class AlignmentError(RuntimeError):
    """Discard the emulation run. The harness does not deliver guest traps."""


def _require_alignment(_cpu, _access, address, size, _value, _data):
    if size in (2, 4, 8) and address % size:
        raise AlignmentError(f"Unaligned {size}-byte guest access at {address:#x}")


class SparcCpu(Uc):
    """Keep hook changes coherent with Unicorn's translated block cache.

    Late block hooks otherwise miss previously translated code on 2.1.4.
    Track instruction hooks too, including hooks installed by external fixtures.
    """
    def __new__(cls):
        # Uc.__new__ is an architecture factory which would return plain Uc.
        # Retain its major/minor binding compatibility check when bypassing it.
        if uc_version()[:2] != version_bind()[:2]:
            raise UcError(UC_ERR_VERSION)
        return object.__new__(cls)

    def __init__(self):
        super().__init__(UC_ARCH_SPARC, UC_MODE_SPARC32 | UC_MODE_BIG_ENDIAN)
        self.c2_hook_types = {}
        self.c2_has_executed = False
        self.c2_native_runner = None
        self.workarounds = {}
        self._flush_fault = False
        self.executable_image = None

    def _refresh_execution_hooks(self, htype):
        if not self.c2_has_executed or not htype & (UC_HOOK_CODE | UC_HOOK_BLOCK):
            return
        try:
            self.ctl_flush_tb()
        except UcError as error:
            self._flush_fault = True
            raise ExecutionError("SPARC late execution hook: cache flush failed, discard CPU") from error
        name = "SPARC late execution hook"
        self.workarounds[name] = self.workarounds.get(name, 0) + 1

    def hook_add(self, htype, callback, *args, **kwargs):
        handle = super().hook_add(htype, callback, *args, **kwargs)
        self.c2_hook_types[handle] = htype
        self._refresh_execution_hooks(htype)
        return handle

    def hook_del(self, handle):
        htype = self.c2_hook_types.get(handle, 0)
        super().hook_del(handle)
        self.c2_hook_types.pop(handle, None)
        self._refresh_execution_hooks(htype)

    def emu_start(self, *args, **kwargs):
        if self._flush_fault:
            raise ExecutionError("SPARC late execution hook: cannot reuse CPU after failed cache flush")
        self.c2_has_executed = True
        try:
            return super().emu_start(*args, **kwargs)
        except UcError as error:
            # Inspect only the immutable image at the faulting PC. Never
            # probe an unknown guest address or a peripheral after a fault.
            if error.errno == UC_ERR_INSN_INVALID and self.executable_image is not None:
                pc = self.reg_read(r.UC_SPARC_REG_PC)
                base, image = self.executable_image
                offset = pc - base
                if 0 <= offset <= len(image) - 4 and not offset & 3:
                    word = int.from_bytes(image[offset:offset+4], "big")
                    if word & 0xc1f80000 == 0x80e80000:
                        raise ExecutionError(f"Unicorn does not implement SPARClite divscc at {pc:#x} "
                                             f"({word:#010x}). No arithmetic result is available") from error
            raise


def _instruction_hooks(cpu):
    return (getattr(cpu, "c2_boundary_hooks", 0)
            or any(t & UC_HOOK_CODE for t in getattr(cpu, "c2_hook_types", {}).values()))


def new_cpu():
    cpu = SparcCpu()
    # Pin the engine's model; this is NOT an MB86833 implementation.
    cpu.ctl_set_cpu_model(CPU_MODEL)
    cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, _require_alignment)
    return cpu


def registers(cpu):
    return {name: hex(cpu.reg_read(getattr(r, "UC_SPARC_REG_" + name.upper())))
            for name in ("pc", "sp", "o0", "o1", "o7", "i0", "i7")}


class ExecutionError(RuntimeError):
    pass


class Boundaries:
    """Stop BEFORE a named instruction; exhaustion at that PC is not a hit."""
    def __init__(self, cpu, addresses):
        self.cpu = cpu
        self.addresses = frozenset(addresses)
        if not self.addresses or any(not 0 <= a <= 0xFFFFFFFF or a & 3 for a in self.addresses):
            raise ValueError("Boundaries must be nonempty aligned addresses")
        self.hit = None
        self.hooks = [cpu.hook_add(UC_HOOK_CODE, self._stop, begin=a, end=a)
                      for a in sorted(self.addresses)]
        cpu.c2_boundary_hooks = getattr(cpu, "c2_boundary_hooks", 0) + len(self.hooks)

    def _stop(self, cpu, address, _size, _data):
        if getattr(cpu, "c2_stepping_delay", None) == address:
            return
        self.hit = address
        cpu.emu_stop()

    def run(self, entry, *, count=25000, timeout_us=0, until=0):
        # Per-call Unicorn timeouts create a watchdog thread, expensive for tiny
        # repeated calls on Windows. The CLI bounds the entire child process.
        if not 0 <= entry <= 0xFFFFFFFF or entry & 3 or count <= 0 or timeout_us < 0:
            raise ValueError("Aligned entry, positive instruction limit and nonnegative timeout required")
        self.hit = None
        try:
            self.cpu.emu_start(entry, until, count=count, timeout=timeout_us)
        except UcError as exc:
            raise ExecutionError(f"Engine fault from {entry:#x}: {exc}; {registers(self.cpu)}") from exc
        pc = self.cpu.reg_read(r.UC_SPARC_REG_PC)
        if self.hit is None or pc != self.hit:
            raise ExecutionError(f"No boundary hit from {entry:#x} within count={count}, "
                                 f"timeout_us={timeout_us}; {registers(self.cpu)}")
        return pc

    def close(self):
        for hook in self.hooks:
            self.cpu.hook_del(hook)
        self.cpu.c2_boundary_hooks -= len(self.hooks)
        self.hooks.clear()


class NativeBlocks:
    """Stop at explicit translated-block entries without instruction counting.

    This preserves native indirect control flow in the measured engine. Only
    use actual block entries (e.g. direct-call destinations) as boundaries.
    A zero per-segment timeout requires an explicitly declared outer watchdog.
    """
    def __init__(self, cpu, addresses, sentinel):
        self.cpu = cpu
        self.addresses = frozenset(addresses)
        if (not self.addresses or sentinel in self.addresses
                or any(not 0 <= a <= 0xFFFFFFF8 or a & 3 for a in (*self.addresses, sentinel))):
            raise ValueError("Distinct aligned block entries and NOP sentinel required")
        if bytes(cpu.mem_read(sentinel, 4)) != bytes.fromhex("01000000"):
            raise ValueError("Native block runner requires a dedicated NOP sentinel")
        if getattr(cpu, "c2_native_runner", None) is not None:
            raise ValueError("Close the active NativeBlocks runner before replacing it on this CPU")
        self.sentinel = sentinel
        self.hit = None
        self.hooks = [cpu.hook_add(UC_HOOK_BLOCK, self._stop, begin=a, end=a)
                      for a in sorted(self.addresses)]
        self.closed = False
        cpu.c2_native_runner = self

    def _stop(self, cpu, address, _size, _data):
        self.hit = address
        cpu.emu_stop()

    def run(self, entry, *, timeout_us=250_000, external_watchdog=False, expected_sp=None):
        """Check the stack at either stop when its expected frame is known.

        A segment may end inside a callee. Leave expected_sp unset in that
        case and call check_stack on the final return before using results.
        Discard the CPU on mismatch. No spill or fill is emulated.
        """
        if _instruction_hooks(self.cpu):
            raise ValueError("SPARC instrumented JMPL guard: remove instruction hooks before native execution")
        if (self.closed or not 0 <= entry <= 0xFFFFFFF8
                or entry & 3 or timeout_us < 0 or (timeout_us == 0 and not external_watchdog)):
            raise ValueError("Native block execution needs no instruction hooks and an explicit watchdog")
        self.hit = None
        try:
            self.cpu.emu_start(entry, self.sentinel, timeout=timeout_us)
        except UcError as exc:
            raise ExecutionError(f"Native block run fault from {entry:#x}: {exc}; {registers(self.cpu)}") from exc
        pc = self.cpu.reg_read(r.UC_SPARC_REG_PC)
        if self.cpu.query(UC_QUERY_TIMEOUT):
            raise ExecutionError(f"Native block watchdog expired from {entry:#x}; {registers(self.cpu)}")
        if self.hit is not None and pc == self.hit:
            stop = self.hit
        elif self.hit is None and pc in (self.sentinel, self.sentinel + 4):
            stop = self.sentinel
        else:
            raise ExecutionError(f"Native block execution stopped without a boundary from {entry:#x}; {registers(self.cpu)}")
        if expected_sp is not None:
            self.check_stack(expected_sp)
        return stop

    def check_stack(self, expected_sp):
        if self.cpu.reg_read(r.UC_SPARC_REG_SP) != expected_sp:
            raise ExecutionError(f"SPARC register-window guard: unexpected SP, expected {expected_sp:#x}; "
                                 f"possible window or fixture corruption; discard CPU; {registers(self.cpu)}")

    def close(self):
        for hook in self.hooks:
            self.cpu.hook_del(hook)
        self.hooks.clear()
        self.closed = True
        if getattr(self.cpu, "c2_native_runner", None) is self:
            self.cpu.c2_native_runner = None


# SPARC instruction register numbers differ from Unicorn enum values.
ARCH_REGS = [getattr(r, f"UC_SPARC_REG_{bank}{i}")
             for bank in ("G", "O", "L", "I") for i in range(8)]


def run_native_to_nop(cpu, entry, end, *, timeout_us=250_000):
    """No instruction hooks/counting: test native indirect control flow.

    Use a fresh CPU with no externally installed instruction hooks. The caller
    supplies a mapped NOP sentinel outside stock code, and sets its return link.
    This engine can report end+4. No such tolerance applies to Boundaries.
    """
    if _instruction_hooks(cpu):
        raise ValueError("SPARC instrumented JMPL guard: remove instruction hooks before native execution")
    if (getattr(cpu, "c2_native_runner", None) is not None or timeout_us <= 0
            or any(not 0 <= a <= 0xFFFFFFF8 or a & 3 for a in (entry, end))):
        raise ValueError("Native mode requires aligned addresses, a watchdog and no boundary hooks")
    if bytes(cpu.mem_read(end, 4)) != bytes.fromhex("01000000"):
        raise ValueError("Direct end must point to a dedicated NOP sentinel")
    initial_sp = cpu.reg_read(r.UC_SPARC_REG_SP)
    try:
        cpu.emu_start(entry, end, timeout=timeout_us)
    except UcError as exc:
        raise ExecutionError(f"Native run fault from {entry:#x}: {exc}; {registers(cpu)}") from exc
    pc = cpu.reg_read(r.UC_SPARC_REG_PC)
    if cpu.query(UC_QUERY_TIMEOUT) or pc not in (end, end + 4):
        raise ExecutionError(f"Native run did not reach NOP sentinel {end:#x}; {registers(cpu)}")
    if cpu.reg_read(r.UC_SPARC_REG_SP) != initial_sp:
        raise ExecutionError(f"SPARC register-window guard: Native return changed caller SP {initial_sp:#x}; "
                             f"possible window/fixture corruption; discard CPU; {registers(cpu)}")
    if isinstance(cpu, SparcCpu):
        cpu.workarounds["SPARC instrumented JMPL"] = "uncounted native mode without instruction hooks"
    return pc


def step_delay(cpu, pc):
    """Execute a known ordinary delay instruction; never skip its effects."""
    word = int.from_bytes(cpu.mem_read(pc + 4, 4), "big")
    op, op3 = word >> 30, (word >> 19) & 63
    if (op == 0 and (word >> 22) & 7 != 4 or op == 1
            or op == 2 and op3 in (0x38, 0x39, 0x3A)):
        raise ExecutionError(f"Unsupported control instruction in delay slot at {pc + 4:#x}")
    try:
        cpu.c2_stepping_delay = pc + 4
        cpu.emu_start(pc + 4, 0, count=1)
        if cpu.reg_read(r.UC_SPARC_REG_PC) != (pc + 8) & 0xFFFFFFFF:
            raise ExecutionError(f"Delay instruction did not advance at {pc + 4:#x}")
    except UcError as exc:
        raise ExecutionError(f"Delay slot fault at {pc + 4:#x}; {registers(cpu)}") from exc
    finally:
        cpu.c2_stepping_delay = None


def split_jmpl(cpu, pc):
    """Explicit workaround: evaluate target BEFORE link write/window restore.

    Returns the next entry address. Does not execute that destination or claim
    native jmpl/nPC/trap correctness. Supports ret, retl, and register calls.
    """
    if pc != cpu.reg_read(r.UC_SPARC_REG_PC):
        raise ExecutionError("split_jmpl requires a stop before this instruction")
    word = int.from_bytes(cpu.mem_read(pc, 4), "big")
    if word >> 30 != 2 or (word >> 19) & 63 != 0x38:
        raise ExecutionError(f"Expected jmpl at {pc:#x}, found {word:08x}")
    rd, rs1 = (word >> 25) & 31, (word >> 14) & 31
    if word & (1 << 13):
        operand = word & 0x1FFF
        if operand & 0x1000:
            operand -= 0x2000
    else:
        operand = cpu.reg_read(ARCH_REGS[word & 31])
    target = (cpu.reg_read(ARCH_REGS[rs1]) + operand) & 0xFFFFFFFF
    if target & 3:
        raise ExecutionError(f"Unaligned jmpl destination {target:#x} at {pc:#x}")
    if rd:
        cpu.reg_write(ARCH_REGS[rd], pc)
    step_delay(cpu, pc)
    if isinstance(cpu, SparcCpu):
        cpu.workarounds["SPARC instrumented JMPL"] = "explicit split with single delay instruction"
    return target
