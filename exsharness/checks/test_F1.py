"""Opt-in F810 controls derived from automation_controls and card_payload_check.

The serial controls use the synthetic prefixes in f810-model/check_model.py.
Run as a script for a process watchdog. No device or card is involved.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


HERE = Path(__file__).resolve()
if HERE.parent.name == "checks":
    sys.path.insert(0, str(HERE.parents[1]))
PACKAGE_HASH = "a82afc56eaaecf7b416b09cc760c157d396829932ecc2722e6c6bbe9b3ef36b7"


class F810Controls(unittest.TestCase):
    def test_existing_thirteen(self):
        from c2re.f810 import Image, controls

        image = Image()
        self.assertEqual(hashlib.sha256(image.data).hexdigest(), PACKAGE_HASH)
        expected = dict(setting_0=0, setting_1=1, setting_2=2, FMODE=17,
                        AUTO=257, PROGRAM=264, SHUTTER=265, APERTURE=266, MANUAL=267)
        expected.update({"C_DIAL+": 26, "C_DIAL-": 27})
        rows = controls(image)
        self.assertEqual(set(rows), set(expected) | {"iso_table", "service_header_rejected"})
        for key, value in expected.items():
            row = rows[key]
            self.assertEqual(int(row["registers"]["v0"], 16), value)
            self.assertEqual(row["stop"], "0x81fff000")
            self.assertIn("MIPS sparse return", row["workarounds"])
            self.assertNotIn("MIPS stale stop PC", row["workarounds"])
        header = rows["service_header_rejected"]
        self.assertEqual((header["stop"], header["registers"]["v0"], header["readback"]),
                         ("0x801cd690", "0xa", ["03000000"]))
        self.assertEqual(rows["iso_table"]["labels"], ["", "80", "100", "200", "400", "800"])

    def test_parser_and_events(self):
        from c2re.f810_extra import automation

        row = json.loads(json.dumps(automation()))
        self.assertEqual(row["sha256"], PACKAGE_HASH)
        self.assertEqual((row["parser"], row["parser_steps"]), ("0x801f5e34", 17779))
        names = "FMODE C_DIAL+ C_DIAL- S1 S2 UP DOWN LEFT RIGHT EXE_M".split()
        codes = [17, 26, 27, 9, 10, 4, 5, 6, 7, 3]
        self.assertEqual([(r["name"], r["state"], r["event"], r["entry"], r["stop"])
                          for r in row["events"]],
                         [(name, state, hex(code | flag), "0x801f58d8", "0x800fde10")
                          for name, code in zip(names, codes)
                          for state, flag in (("ON", 0), ("OFF", 128))])
        branches = [("STANDBY", 0x801f5c8c), ("P_MULTI", 0x801f5c94),
                    ("PIX_STILL", 0x801f5d0c), ("PIX_MJ", 0x801f5d14), ("GET_MODE", 0x801f5d1c)]
        self.assertEqual([(r["name"], r["target"], r["value"], r["stop"])
                          for r in row["constant_zero"]],
                         [(name, hex(target), "0x0", "0x801f62b4") for name, target in branches])
        for name in ("MIPS delay-slot store", "MIPS sparse return", "MIPS stale stop PC"):
            self.assertTrue(row["workarounds"][name])

    def test_payload_pair(self):
        from c2re.f810 import Image
        from c2re.f810_extra import payload

        data = Image().data
        self.assertEqual(int.from_bytes(data[24:28], "little"), ~sum(data[512:]) & 0xffffffff)
        row = json.loads(json.dumps(payload()))
        self.assertEqual(row["package"], PACKAGE_HASH)
        self.assertIs(row["live"], False)
        self.assertIs(row["service_sum_matches"], True)
        self.assertEqual(row["results"], {"matching": 0, "mismatch": 5})
        self.assertTrue(row["workarounds"]["MIPS stale stop PC"])
        self.assertTrue(row["workarounds"]["MIPS sparse return"])
        self.assertEqual(row["substitutions"], ["one task delay at 0x8016e6bc"])

    def test_delay_limited_to_payload_control(self):
        from c2re.f810 import Image, execute

        image = Image()
        buf, meta = 0xa05d0400, 0x802d359c
        args = (buf, meta)
        for entry, params in ((0x801f6490, dict(args=args)), (0x801cd754, dict(args=args[::-1])),
                              (0x801cd754, dict(args=args, stops=(0x8016e6bc,))),
                              (0x801cd754, dict(args=args, io=(("read", 0xff124000, 4, 0),)))):
            with self.subTest(entry=entry, params=params), self.assertRaisesRegex(ValueError, "payload control"):
                execute(image, entry, payload_delay=True, **params)
        with self.assertRaisesRegex(RuntimeError, "payload delay"):
            execute(image, 0x801cd754, args=args, ram=[(buf, 32), (meta, 132)],
                    data=[(meta + 128, (31).to_bytes(4, "little"))], payload_delay=True)

    def test_two_serial_prefixes(self):
        from c2re.f810_extra import identity

        for serial, tag in ((b"Y-741", b"0741"), (b"Y-742", b"0742")):
            with self.subTest(serial=serial):
                result = identity(serial)
                self.assertIsInstance(result, bytes)
                self.assertEqual(result, b"\x01\x54" + tag)
        with self.assertRaises(ValueError):
            identity(b"Y-743")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        unittest.main(argv=[sys.argv[0], *sys.argv[2:]])
    else:
        child = subprocess.run([sys.executable, "-B", str(HERE), "--worker", *sys.argv[1:]],
                               timeout=60, capture_output=True)
        sys.stdout.buffer.write(child.stdout)
        sys.stderr.buffer.write(child.stderr)
        if child.returncode or b"\nOK\n" not in child.stderr.replace(b"\r", b""):
            raise SystemExit(1)
