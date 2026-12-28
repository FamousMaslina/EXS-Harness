"""Differential raw-wrapper versus isolated native dispatcher control.

A wrapper fault is an incomplete model result. It never counts as a successful
single-CPU read, nor as proof of a defect on the MB86833 camera.
"""
from struct import pack
from .firmware import load_firmware
from .smartmedia import CardImage, NativeCard
from .sparc import ExecutionError, registers
from unicorn import UC_ERR_EXCEPTION, UcError, sparc_const as r


def check_storage_context():
    # Distinctive sector bytes prevent zero-filled backing from satisfying I/O.
    data = bytes((i * 37 + 19) & 255 for i in range(512))
    image = CardImage(data + bytes(2047 * 512))
    fw = load_firmware("global")
    isolated = NativeCard(fw, image)
    try:
        if isolated.read_sector(0) != data:
            raise AssertionError("Isolated native NAND/ECC control differs")
        isolated_result = {"status": "passed", "reads": isolated.reads, "board": isolated.summary()}
    finally:
        isolated.close()
    combined = NativeCard(fw, image)
    cpu, board = combined.board.cpu, combined.board
    result = {"stock": fw.identity(), "isolated_dispatcher": isolated_result,
              "single_cpu_raw_wrapper": {"entry": "0x20098", "status": "running"},
              "scope": "synthetic initialized NAND; positive division substitutions; no Core or MCU"}
    caller = result["single_cpu_raw_wrapper"]
    for address in (0x17EE180, 0x17E1CEC):
        cpu.mem_write(address, pack(">I", 0xFFFFFFFF))
    cpu.mem_write(0x17C0FFC, b"\xa5" * 520)
    cpu.reg_write(r.UC_SPARC_REG_SP, board.STACK)
    cpu.reg_write(r.UC_SPARC_REG_O7, board.SENTINEL - 8)
    for i, value in enumerate((1, 0, 0x17C1000, 1)):
        cpu.reg_write(getattr(r, f"UC_SPARC_REG_O{i}"), value)
    entry = 0x20098
    caller["boundaries"] = []
    try:
        for _ in range(32):
            stop = board.run_blocks(combined.runner, entry)
            caller["boundaries"].append({"entry": hex(stop), "registers": registers(cpu)})
            if stop == board.SENTINEL:
                break
            if stop not in combined.arithmetic:
                raise AssertionError(f"Raw wrapper reached recovery/write boundary {stop:#x}")
            left, right = cpu.reg_read(r.UC_SPARC_REG_O0), cpu.reg_read(r.UC_SPARC_REG_O1)
            if not 0 <= left <= 0x7FFFFFFF or not 1 <= right <= 0x7FFFFFFF:
                raise AssertionError("Raw-wrapper arithmetic outside declared operand contract")
            operation = combined.arithmetic[stop]
            value = left % right if operation == "mod" else left // right
            board.substitutions.append({"entry": hex(stop), "operation": operation,
                                        "left": left, "right": right, "result": value,
                                        "reason": "unsupported SPARClite divscc"})
            cpu.reg_write(r.UC_SPARC_REG_O0, value)
            entry = cpu.reg_read(r.UC_SPARC_REG_O7) + 8
        else:
            raise AssertionError("Raw wrapper exceeded boundary budget")
        if (cpu.reg_read(r.UC_SPARC_REG_SP) != board.STACK
                or cpu.reg_read(r.UC_SPARC_REG_O0) != 1
                or bytes(cpu.mem_read(0x17C1000, 512)) != data
                or bytes(cpu.mem_read(0x17C0FFC, 4)) != b"\xa5" * 4
                or bytes(cpu.mem_read(0x17C1200, 4)) != b"\xa5" * 4):
            raise AssertionError("Single-CPU wrapper status/stack/bytes/guard oracle differs")
        caller["status"] = "passed"
    except ExecutionError as exc:
        # Retain this specific measured failure, not arbitrary timeouts or new
        # faults. A changed failure must fail the investigation for review.
        if (not isinstance(exc.__cause__, UcError) or exc.__cause__.errno != UC_ERR_EXCEPTION
                or cpu.reg_read(r.UC_SPARC_REG_PC) != 0x20170
                or cpu.reg_read(r.UC_SPARC_REG_SP) != 0x17FEC90
                or cpu.reg_read(r.UC_SPARC_REG_I7) != 1 or board.card.read_count != 530):
            raise
        caller.update(status="unsupported", error=str(exc), registers=registers(cpu),
                      diagnosis="SPARC single-CPU storage: outer SP and i7 match depth-nine "
                                "register-window aliasing. No spill/fill model or hardware attribution")
    finally:
        caller["board"] = board.summary()
        combined.close()
    result["single_cpu_supported"] = caller["status"] == "passed"
    return result
