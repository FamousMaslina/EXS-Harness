"""CLI and isolated execution worker for the two C-720 editions."""
from argparse import Namespace
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from c2re.c720 import Images, STACK, PACKAGE, call, check, routines
from c2re.st20 import RETURN, listing
from c2re.c720_update import replay
from c2re.c720_display import display
from c2re.c720_usb import inspect


def commands(sub, full):
    usb = sub.add_parser("usb", help="C-720 descriptors and offline checks, or explicit live identity")
    usb.add_argument("--camera", dest="region", required=True, choices=["c720uz"])
    transport = usb.add_mutually_exclusive_group()
    transport.add_argument("--volume", help="Explicit removable Windows USB drive letter, e.g. X:")
    transport.add_argument("--live", type=int, nargs=2, metavar=("BUS", "ADDRESS"))
    usb.add_argument("--device-info", action="store_true", help="Try service GetDeviceInfo after model check")
    if not full:
        for name in ("update", "gui"):
            p = sub.add_parser(name, help="Show the C-720 update replay")
            p.add_argument("--camera", dest="region", required=True, choices=["c720uz"])
            update_args(p)


def update_args(p):
    p.add_argument("--system", action="store_true", help="C-720 boot-only replay")
    p.add_argument("--slow", action="store_true", help="C-720 guest transform, sum, erase, program and readback")


def dispatch(args, out, report, run_process, harness, full):
    check(not (getattr(args, "firmware", None) or getattr(args, "skip", 0) or
               getattr(args, "base", None) is not None or getattr(args, "format", "auto") != "auto"),
          "C-720 requires the original service ZIP at the profile path and fixed mappings")
    identity = Images().identity()
    report["c720uz"] = identity
    if args.command == "info":
        print(json.dumps(identity, indent=2))
        return
    if args.command == "ghidra":
        raise ValueError("This Ghidra exporter requires SPARC. Use disasm for ST20-C1.")
    request = out/"request.json"
    job = {key: str(v.resolve()) if isinstance(v, Path) else v for key, v in vars(args).items()}
    request.write_text(json.dumps(dict(job, full=full, expected=identity), indent=2), encoding="utf-8")
    timeout = 510 if getattr(args, "slow", False) else 120
    text = run_process([sys.executable, "-B", harness/"c2re/c720_cli.py", request],
                       out, "execution", report, timeout=timeout)
    result = json.loads(text)
    if "error" in result:
        raise RuntimeError(result["error"])
    check(Images().identity() == identity, "C-720 inputs changed")
    report["result"] = result
    if args.command in ("gui", "update"):
        display(out, result)
        print(f"Offline update replay  {out/'update.html'}")
        for e in result["events"]:
            print(f"{100*e['done']//e['total']:3}%  {e['label']}")
    elif args.command in ("usb", "run"):
        if args.command == "usb" and "controller" in result:
            result = dict(result, controller={k:v for k,v in result["controller"].items() if k != "setup"})
        print(json.dumps(result, indent=2))


def installed(out, report, run_process, harness, full):
    if not PACKAGE.exists():
        report["c720_checks"] = "optional package absent"
        return
    results = report["c720_checks"] = {}
    for command in ["routines", "usb", "update"] + (["board", "camera"] if full else []):
        dest = out/("c720uz-"+command)
        dest.mkdir()
        record = results[command] = {}
        dispatch(Namespace(command=command, region="c720uz", row=0, card=None, photo=None, index=1,
                           width=None, height=None, sensor=None, live=None, device_info=False,
                           system=False, slow=False), dest, record, run_process, harness, full)


def execute(images, args, out):
    command = args.command
    if command == "routines":
        return routines(images)
    if command == "usb":
        if getattr(args, "volume", None):
            from c2re.c720_windows import windows_probe
            result = inspect(images, args.full)
            result.update(windows_probe(args.volume, args.device_info), live=True)
            return result
        return inspect(images, args.full, args.live, args.device_info)
    if command in ("update", "gui"):
        initial = None
        if getattr(args, "nor", None):
            path = Path(args.nor)
            check(path.is_file() and path.stat().st_size == 0x200000, "Expected 2 MiB NOR")
            initial = path.read_bytes()
        result = replay(images, initial, system=args.system, slow=args.slow)
        if initial is not None:
            check(path.read_bytes() == initial, "NOR input changed")
        return result
    if command == "disasm":
        check(0 < args.size <= 65536, "Expected 1..65536 bytes")
        data = images.bus_with_code().read(args.start, args.size)
        text = "\n".join(listing(data, args.start))
        (out/"st20.asm").write_text(text+"\n", encoding="ascii")
        return dict(start=hex(args.start), size=len(data), file="st20.asm")
    if command == "run":
        device = None
        if getattr(args, "mmio", None):
            from c2re.c720_board import Script
            items = [(op, int(a, 0), int(z, 0), int(v, 0)) for op, a, z, v in args.mmio]
            check(len(items) <= 4096 and all(op in ("read", "write") and 0 <= a <= 0xffffffff and
                  z in (1, 2, 4) and 0 <= v < 1 << (8*z) for op, a, z, v in items), "Bad MMIO")
            device = Script(items)
        bus = images.bus_with_code(device) if not args.ram else images.bus(device, args.ram)
        if device:
            check(all(not any(a+width > base and a < base+len(data) for base, data in (*bus.rom, *bus.ram))
                      for _, a, width, _ in items), "MMIO overlaps memory")
        for address, raw in args.data:
            bus.put(int(address, 0), bytes.fromhex(raw))
        stop = args.stop if args.stop is not None else RETURN
        if stop != RETURN:
            bus.span(stop, 1, "execute")
        check(args.entry != stop and sum(n for _, n in args.read) <= 65536 and
              all(n > 0 for _, n in args.read) and 0 < args.timeout_ms <= 60000, "Invalid run options")
        cpu = call(bus, args.entry, args.arg, stack=args.stack if args.stack is not None else STACK,
                   limit=1000000 if args.count is None else args.count, seconds=args.timeout_ms/1000, stop=stop)
        if device:
            check(len(device.log) == len(items), "Incomplete MMIO script")
        return dict(execution=cpu.state(), transfers=device.log if device else [],
                    readback=[dict(address=hex(a), bytes=bus.read(a, n).hex()) for a, n in args.read])
    if args.full:
        from c2re.c720_board import exercise
        return exercise(images, args, out)
    raise ValueError("Unknown C-720 command")


if __name__ == "__main__":
    try:
        job_path = Path(sys.argv[1])
        args = Namespace(**json.loads(job_path.read_text(encoding="utf-8")))
        images = Images()
        check(images.identity() == args.expected, "C-720 package changed before execution")
        print(json.dumps(execute(images, args, job_path.parent)))
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
