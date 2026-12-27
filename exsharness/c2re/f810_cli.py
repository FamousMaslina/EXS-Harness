"""EXS-Harness entry point and isolated worker for SU-525."""
from argparse import Namespace
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from c2re.f810 import Image, PACKAGE, STACK, RETURN, check, controls, execute


def dispatch(args, out, report, run_process, harness, full):
    check(getattr(args, "base", None) is None and not getattr(args, "skip", 0)
          and getattr(args, "format", "auto") == "auto", "F810 requires fixed SU-525 mappings")
    check(not getattr(args, "row", 0) and not getattr(args, "card", None),
          "The F810 board has no card reader model")
    check(args.command in ("run", "info", "routines", "disasm") or (full and args.command == "board"),
          "Use F810 disasm for MIPS. Ghidra export is SPARC only.")
    path = (getattr(args, "firmware", None) or PACKAGE).resolve()
    identity = Image(path).identity()
    report["f810"] = identity
    if args.command == "info":
        print(json.dumps(identity, indent=2))
        return
    request = out / "request.json"
    job = dict(vars(args), firmware=path, expected=identity, full=full)
    request.write_text(json.dumps(job, default=str, indent=2), encoding="utf-8")
    response = run_process([sys.executable, "-B", harness / "c2re/f810_cli.py", request],
                           out, "execution", report, timeout=30)
    result = json.loads(response)
    check(Image(path).identity() == identity, "F810 input changed during execution")
    if "error" in result:
        raise RuntimeError(result["error"])
    report["result"] = result
    if args.command in ("run", "disasm"):
        print(json.dumps(result, indent=2))


def installed(out, report, run_process, harness, full):
    if not PACKAGE.exists():
        report["f810_checks"] = "optional package absent"
        return
    results = report["f810_checks"] = {}
    for command in ["routines"] + (["board"] if full else []):
        dest = out / ("f810-" + command)
        dest.mkdir()
        record = results[command] = {}
        dispatch(Namespace(command=command), dest, record, run_process, harness, full)


def worker(job):
    args = Namespace(**json.loads(job.read_bytes()))
    image = Image(args.firmware)
    check(image.identity() == args.expected, "F810 package changed before execution")
    if args.command == "routines":
        return controls(image)
    if args.command == "board" and args.full:
        from c2re.f810_board import board
        return board(image)
    if args.command == "disasm":
        import capstone
        check(not args.start % 4 and not args.size % 4 and 0 < args.size <= 65536,
              "Expected aligned MIPS range of 4..65536 bytes")
        data = image.read(args.start, args.size)
        decoder = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64 | capstone.CS_MODE_LITTLE_ENDIAN)
        lines = []
        for i in range(0, len(data), 4):
            chunk = data[i:i+4]
            addr = args.start + i
            insn = next(decoder.disasm_lite(chunk, addr), None)
            text = f"{insn[2]} {insn[3]}".rstrip() if insn else ".word 0x%08x" % int.from_bytes(chunk, "little")
            lines.append(f"{addr:08x}  {chunk.hex()}  {text}")
        (job.parent / "mips.asm").write_text("\n".join(lines)+"\n", encoding="ascii")
        return dict(start=hex(args.start), size=len(data), file="mips.asm", capstone=capstone.__version__,
                    package_offset=hex(image.offset(args.start, args.size)))
    check(args.command == "run", "Unknown F810 request")
    data = [(int(a, 0), bytes.fromhex(h)) for a, h in args.data]
    io = [(op, int(a, 0), int(n, 0), int(v, 0)) for op, a, n, v in getattr(args, "mmio", [])]
    check(not io or args.full, "Peripheral fixtures require Full")
    stack = STACK if args.stack is None else args.stack
    return execute(image, args.entry, args=args.arg, ram=args.ram, data=data, reads=args.read,
                   stops=(RETURN if args.stop is None else args.stop,),
                   stack=stack, saved={"FP": stack} if io else None,
                   limit=100000 if args.count is None else args.count, timeout_ms=args.timeout_ms, io=io)


if __name__ == "__main__":
    try:
        print(json.dumps(worker(Path(sys.argv[1]))))
    except Exception as error:
        print(json.dumps(dict(error=f"{type(error).__name__}: {error}")))
