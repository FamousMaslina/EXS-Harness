"""Run the pinned SX745 application in a bounded child."""

import json
from pathlib import Path
import sys


def dispatch(args, out, report, run_process):
    from .z2 import read_image, validate

    path = args.firmware.resolve() if args.firmware else None
    if args.base is not None or args.skip or args.format == "raw":
        raise ValueError("Z2 requires an intact SX745 container at its original address")
    identity = validate(read_image(path))
    command = [sys.executable, "-B", Path(__file__).resolve(), args.command]
    if path:
        command.append(path)
    data = json.loads(run_process(command, out, "z2", report, timeout=30))
    if data["sha256"] != identity or validate(read_image(path)) != identity:
        raise RuntimeError("SX745 input changed during execution")
    report["z2"] = data


def fixture(command, out, report, run_process):
    argv = [sys.executable, "-B", Path(__file__).resolve(), command]
    report["z2"] = json.loads(run_process(argv, out, command, report, timeout=160))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Use assertions for SX745 controls")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from c2re.z2 import application

    operation, *paths = sys.argv[1:]
    if operation in ("z2-media", "z2-boot"):
        if operation == "z2-boot":
            from c2re.z2_boot import replay
        else:
            from c2re.z2_media import replay

        print(json.dumps(replay()))
        raise SystemExit(0)
    if operation not in ("info", "routines"):
        raise ValueError("Unknown Z2 operation")
    print(json.dumps(application(*paths, execute=operation == "routines")))
