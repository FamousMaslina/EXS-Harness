"""Compatibility entry point. EXS-Harness implementation: ../exsharness/."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "exsharness"))
from exs_cli import ROOT, main, run_process, write_json

if __name__ == "__main__":
    raise SystemExit(main())
