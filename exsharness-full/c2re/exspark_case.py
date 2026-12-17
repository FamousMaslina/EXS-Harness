"""Isolated adapter: execute preserved tests with the new independent oracles."""
import argparse
import importlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.integration import WorkObserver, require_completion


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("input", "gui", "responsive", "repaint"), required=True)
    for name in ("sources", "build", "core-build", "firmware", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.sources))
    module = importlib.import_module("verify_" + args.kind)
    if args.kind == "input":
        original = module.check_completion
        def checked(events, completed=True, control=True, modes=(1, 0)):
            require_completion([(int(e["entry"], 16), e["args"]) for e in events],
                               ready=completed, control=control, modes=modes)
            return original(events, completed, control, modes)
        module.check_completion = checked
    machines = []
    if args.kind == "responsive":
        symbols = {parts[2]: int(parts[0], 16) for line in (args.core_build / "core.symbols.txt").read_text().splitlines()
                   if len(parts := line.split()) == 3}
        class CheckedMachine(module.Machine):
            def __init__(self, *values):
                super().__init__(*values)
                self.work_observer = WorkObserver(self.cpu)
                self.work_records = []
                machines.append(self)

            def idle(self):
                loaded = bool(self.word(0x17EF8D0) & 8)
                base = self.state() + 888 if loaded else 0
                visible = loaded and self.word(base + symbols["visible"]) == 2
                settled = False
                if visible:
                    settled = (self.word(base + symbols["dirty_row"]) == 240
                               and not self.call(base + symbols["catalog_busy"]))
                    self.work_observer.reset()
                result = super().idle()
                if visible:
                    self.work_records.append(self.work_observer.finish(settled=settled))
                return result
        module.Machine = CheckedMachine
    try:
        if args.kind == "repaint":
            module.child(args.build, args.firmware, args.out)
        else:
            module.child(args.build, args.core_build, args.firmware, args.out)
        if machines:
            data = json.loads(args.out.read_text())
            data["shared_work_checks"] = {"ticks": sum(len(m.work_records) for m in machines),
                "max_written_rows": max(record["written_rows"] for m in machines for record in m.work_records),
                "same_bytes_writes_checked": True, "physical_timing_validated": False}
            args.out.write_text(json.dumps(data, indent=2) + "\n")
    finally:
        for machine in machines:
            machine.work_observer.close()


if __name__ == "__main__":
    main()
