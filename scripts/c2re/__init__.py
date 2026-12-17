"""Compatibility import path for the approved EXS-Harness implementation."""
from pathlib import Path

__path__ = [str(Path(__file__).resolve().parents[2] / "exsharness/c2re")]
