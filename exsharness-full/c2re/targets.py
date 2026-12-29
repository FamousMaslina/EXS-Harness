"""CLI profile selection and isolated children for camera-independent workflows."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from .firmware import COOLPIX, PROFILES, ROOT, selected, stock_path


def number(value):
    return int(value, 0)


def image_options(parser, *, custom=False, stock=False, z2=False):
    if custom:
        parser.set_defaults(region="custom")
    else:
        choices = list(PROFILES) + ["c720uz", "f810"] + ([] if stock else ["custom"])
        if z2:
            choices.append("z2")
        parser.add_argument("--camera", "--region", dest="region", required=True, choices=choices)
    parser.add_argument("--firmware", type=Path, required=custom, help="Local custom image or original F810 SU525.bin or Z2 application BIN")
    parser.add_argument("--base", type=number, help="Application VA (default raw 0, update 0x10000)")
    parser.add_argument("--format", choices=("auto", "raw", "update"), default="auto")
    parser.add_argument("--skip", type=number, default=0, help="Bytes to omit from raw file")


def add_commands(sub):
    sub.add_parser("profiles", help="List camera profiles and expected filenames")
    for name, description in (
            ("info", "Validate and identify a stock or custom image"),
            ("custom", "Inspect a custom .bin or run a routine with --entry"),
            ("run", "Run one routine with explicit memory and register arguments"),
            ("routines", "Run the selected stock camera controls")):
        parser = sub.add_parser(name, help=description, description=description)
        image_options(parser, custom=name == "custom", stock=name == "routines", z2=name in ("info", "routines"))
        if name not in ("run", "custom"):
            continue
        parser.add_argument("--mmio", nargs=4, action="append", default=[],
                            metavar=("OP", "ADDRESS", "WIDTH", "VALUE"),
                            help="Repeat in guest order for a custom camera or F810. OP is read or write")
        parser.add_argument("--entry", type=number, required=name == "run")
        parser.add_argument("--stop", type=number, help="Stop before this PC instead of returning")
        parser.add_argument("--ram", type=number, nargs=2, action="append", default=[], metavar=("BASE", "SIZE"))
        parser.add_argument("--stack", type=number)
        parser.add_argument("--arg", type=number, action="append", default=[], help="F810 a0 through a3, SPARC o0 through o5 or C1 A, B, workspace arguments")
        parser.add_argument("--data", nargs=2, action="append", default=[], metavar=("ADDR", "HEX"))
        parser.add_argument("--read", type=number, nargs=2, action="append", default=[], metavar=("ADDR", "SIZE"))
        parser.add_argument("--timeout-ms", type=number, default=1000)
        parser.add_argument("--count", type=number, help="Instruction limit (SPARC requires --stop)")


def profiles():
    from .c720 import profile
    from . import f810
    return {key: {**asdict(profile), "filename": stock_path(key).relative_to(ROOT).as_posix(),
                  "present": stock_path(key).is_file()}
            for key, profile in PROFILES.items()} | {
                "z2": {"camera": "Konica Minolta DiMAGE Z2", "model": "SX745", "cpu": "ARM LE",
                       "filename": "DIMAGE-Z2/Z2V102.EXE", "commands": ["info", "routines"],
                       "present": (ROOT / "DIMAGE-Z2/Z2V102.EXE").is_file()},
                "f810": f810.profile(), "c720uz": profile(), "custom": {"camera": "Custom SPARC32 big-endian",
                                                               "formats": ["raw", "update"]}}


def dispatch(args, out, report, run_process, harness):
    if args.command == "profiles":
        report["profiles"] = profiles()
        print(json.dumps(report["profiles"], indent=2))
        return
    fw = selected(args)
    report["image"] = fw.identity()
    if args.command == "custom" and args.entry is None:
        if (args.stop is not None or args.ram or args.stack is not None or args.arg or args.data
                or args.mmio or args.read or args.count is not None or args.timeout_ms != 1000):
            raise ValueError("Supply --entry for execution options")
    if args.command == "info" or args.command == "custom" and args.entry is None:
        print(json.dumps(report["image"], indent=2))
        return
    if args.command in ("run", "custom") and args.count is not None and args.stop is None:
        raise ValueError("--count needs --stop, native returns are uncounted")
    job = dict(vars(args))
    for key, value in job.items():
        if isinstance(value, Path):
            job[key] = str(value.resolve())
    job["expected"] = report["image"]
    request = out / "request.json"
    request.write_text(json.dumps(job, indent=2), encoding="utf-8")
    text = run_process([sys.executable, "-B", harness / "c2re/target_child.py", request],
                       out, "execution", report, timeout=110 if args.command == "routines" else 20)
    result = json.loads(text)
    if "error" in result:
        raise RuntimeError(result["error"])
    report["result"] = result
    if args.command != "routines":
        print(json.dumps(result, indent=2))


def installed_checks(out, report, run_process, harness):
    """Keep both C-2 images mandatory. Explicitly identify optional missing Nikon packages."""
    checks = report["camera_routines"] = {}
    for key in PROFILES:
        if key in COOLPIX and not stock_path(key).exists():
            checks[key] = {"status": "unavailable", "reason": "optional firmware absent"}
            continue
        args = argparse.Namespace(command="routines", region=key, firmware=None,
                                  base=None, format="auto", skip=0)
        dest = out / key
        dest.mkdir()
        record = {"status": "running"}
        checks[key] = record
        dispatch(args, dest, record, run_process, harness)
        if selected(args).identity() != record["image"]:
            raise RuntimeError(f"Image changed during {key} checks")
        record["status"] = "passed"
