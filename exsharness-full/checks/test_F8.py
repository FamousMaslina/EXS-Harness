"""SU-525 RAW setup. Expected values from the Full 3.8 RAW ISO observations."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest


HERE = Path(__file__).resolve()
STOCK = "a82afc56eaaecf7b416b09cc760c157d396829932ecc2722e6c6bbe9b3ef36b7"


def read_only(event, args):
    if event == "open" and (args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT |
                                       os.O_TRUNC | os.O_APPEND)
                            or "fpupdate.dat" in str(args[0]).lower()):
        raise AssertionError("Unexpected host file access")


def worker():
    sys.addaudithook(read_only)
    sys.path.insert(0, str(HERE.parents[1]))
    from c2re.f810 import Image
    from c2re.f810_raw import capture, policy

    image = Image()
    for bad in (-1, 0, 9, 0x100000007, True, 7.0, "7"):
        try:
            capture(image, bad)
        except (ValueError, TypeError):
            continue
        raise AssertionError(f"Accepted invalid ISO code {bad!r}")
    result = dict(policy=policy(image), rows=[capture(image, i) for i in range(1, 9)])
    assert sha256(image.data).hexdigest() == STOCK
    print(json.dumps(result))


class RawSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run([sys.executable, "-B", str(HERE), "--worker"],
                             timeout=150, capture_output=True)
        if run.returncode or run.stderr:
            raise AssertionError(run.stderr.decode(errors="replace"))
        cls.report = json.loads(run.stdout)

    def test_menu_clamp_and_independent_resets(self):
        p = self.report["policy"]
        self.assertEqual(p["selector"], dict(mode=6, drive=0, context=1,
                                             codes=[2, 2, 2, 3, 5, 6, 6, 6, 6]))
        self.assertEqual(p["restore"], [0, 2, 3, 5, 6, 7])
        self.assertEqual(p["action"], 1)
        self.assertEqual(p["after_action"], [2, 1, 7])
        self.assertEqual(p["after_mode"], ["02000000", "01000000"])

    def test_raw_command_and_phase_registers(self):
        # A synthetic register mirror and default corrections. No sensor or RAF.
        rows = self.report["rows"]
        self.assertEqual(len(rows), 8)
        indexes = [0, 1, 2, 4, 4, 5, 6, 7]
        fields = [103, 103, 137, 306, 306, 475, 644, 475]
        for code, (r, index, field) in enumerate(zip(rows, indexes, fields), 1):
            with self.subTest(iso=code):
                # SU525.bin + 0x80200 + (0x8026f1b0 - 0x8008d000).
                self.assertEqual(r["row"], [3, 3, 1, 2048, 3080, 1])
                command = bytes.fromhex(r["command"])
                self.assertEqual(len(command), 136)
                self.assertEqual(struct.unpack_from("<II", command, 20), (7, code))
                self.assertEqual((r["index"], r["trim"]), (index, 0))
                self.assertEqual(len(r["dma"]), 7)
                self.assertEqual(r["dma"][4::2], [2048 * 1540 * 2] * 2)
                writes = {}
                for _, op, address, value in r["mmio"]:
                    if op == "write":
                        writes.setdefault(int(address, 16), []).append(int(value, 16))
                self.assertEqual(writes[0xff10200c], [0xb0001, 0xb0003])
                self.assertEqual(writes[0xff102010], [0x3107ff] * 2)
                self.assertEqual(writes[0xff102014], [0x900603] * 2)
                self.assertEqual(r["serial"], [field, field])
                self.assertEqual([x for x in writes[0xff102058] if x >> 10 == 0x40000],
                                 [0x10000000 | field] * 2)


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    else:
        unittest.main()
