"""One CPU job per process, additionally bounded by the parent process watchdog."""
from argparse import Namespace
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.experiment import execute, routines
from c2re.firmware import selected


def main():
    args = Namespace(**json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    firmware = selected(args)
    if firmware.identity() != args.expected:
        raise RuntimeError("The firmware changed before execution")
    if args.command == "routines":
        return routines(firmware)
    if args.count is None:
        args.count = 100000
    return execute(firmware, args)


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
