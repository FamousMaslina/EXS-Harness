"""Opt-in simulated Z2 shooting and cold-scan checks against the V1.0 replay."""
from hashlib import sha256
import json
import subprocess
import sys
import unittest

from test_Z1 import EDITION, ROOT, evidence


WORKER = """
import importlib, json, os, sys
from pathlib import Path
opened = set()

def readonly(event, args):
    if event == 'open':
        path, mode, flags = args
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise AssertionError((event, args))
        if isinstance(path, str):
            opened.add(Path(path).resolve())
    if event in ('os.remove', 'os.rename', 'os.mkdir', 'os.rmdir', 'socket.connect'):
        raise AssertionError((event, args))

sys.path.insert(0, sys.argv[1])
sys.addaudithook(readonly)
result = importlib.import_module('c2re.' + sys.argv[2]).replay()
missing = set(map(Path, sys.argv[3:])) - opened
assert not missing, missing
print(json.dumps(result))
"""


def replay(case, module, inputs):
    paths = {ROOT / name: digest for name, digest in inputs.items()}

    def check_inputs():
        for path, digest in paths.items():
            case.assertEqual(sha256(path.read_bytes()).hexdigest(), digest, path)

    check_inputs()
    case.addCleanup(check_inputs)
    proc = subprocess.run(
        [sys.executable, "-B", "-c", WORKER, EDITION, module, *paths],
        cwd=ROOT, timeout=180, capture_output=True, text=True,
    )
    case.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
    return json.loads(proc.stdout)


class Shooting(unittest.TestCase):
    def test_native_save_and_scan(self):
        expected = evidence(
            "analysis/z2-v10/raw-results.json",
            "2225c05c6cf9bdb45ee80ae7cb7d54e91c6f4783f5ebaac6c00f69814720a089",
        )
        self.assertEqual(expected.pop("full"), "3.9")
        folder = "fw/z2/frames/"
        actual = replay(self, "z2_shooting", {
            "DIMAGE-Z2/v10/build/EXS-Z2-V1.0.BIN": expected["firmware_sha256"],
            folder + "PICT0001.JPG": expected["raw_sha256"],
            folder + "PICT0002.JPG": expected["jpeg_sha256"],
        })
        for field, value in expected.items():
            with self.subTest(field=field):
                self.assertEqual(actual[field], value)


if __name__ == "__main__":
    unittest.main()
