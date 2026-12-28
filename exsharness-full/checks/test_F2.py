"""Opt-in Full F810 xD regression. No card, filesystem export or physical flash.

Trace digests pin the original Full 3.7 f810-xd/validation.json rows, serialized
as ordered lists of TRACE fields with sorted object keys and compact separators.
The expected flash images below are independently computed from SU525.bin.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


HERE = Path(__file__).resolve()
FULL = HERE.parents[1] if HERE.parent.name == "checks" else HERE.parents[2] / "exsharness-full"
sys.path.insert(0, str(FULL))
START, END, BLOCK = 0x80000, 0x7d0000, 0x10000
PACKAGE_HASH = "a82afc56eaaecf7b416b09cc760c157d396829932ecc2722e6c6bbe9b3ef36b7"
TRACE = ("events", "file", "calls", "stages", "reads", "polls", "locks", "parsed",
         "input", "installed", "advertised")
TRACES = {
    "stock": "0508f546300d0ff80127fdc37360800815401ed68964fabe4c3111b8ba3dfe5a",
    "change": "5cd96ae4a699836c0c354f29459062215086f92baed833402bd8e20415d91e04",
    "restore": "f7f773fdfde4a1358c78ee2a3bbc7073be6ba8e74c6834bd1d07273a6b4f05e2",
    "missing": "e5518867efc88961ff0d04aa089a17ed3dbd8ff4b43647a4d9a2d52c70f17ede",
    "service": "4c583dc5a84dfd6abe4dc8bba3c54d6ed84cbde6093035dd365b991a566637ef",
    "target": "495244cc0744c5c4d7d7e9c83f956bb72ff95b68f59abf203a2b13989e05ec65",
    "same": "271d5a40cebbe8d0e2e1a4a86ac621ac30d7b8e645b9db63996cdea43997cfcc",
    "invalid-version": "dfeca47b32d017e3dd5b30cb7d76ade81b114c36165566ea1095d675cf0457f5",
    "size": "2e5020a677c71a458df4677f35e9f334776df23f7e4dc5876134498053e686b5",
    "short": "434289416b191f963e340b3cfc969ff09e70c45320c6f90580e7027d19fdc98e",
    "checksum": "dac1f4da2a07cd4191a2b88f44c007621b2321b38e15d07539911c3ff486edbf",
    "drop": "6ce58c4bc6813ca437b50bbd294d153a69234296d5db63a51d6ca14955d18a66",
    "cancel": "5307bf55ac79e2b10052048b87892c55bd9f69b1e1c96776f255855333f8bcbc",
    "type1": "987c7ca789eb1538f1bc2bf789fd30a2c22bb6b3530d595b2f6c3297b5a5d2b7",
    "offset": "0af66f363b42a2e40cdb02ccdbfb20c0193aae1583fdd783e12c865736240fa2",
    "decoded-marker": "490f64966adb0dd3b7d4f5e54639bd6d69b8794fea6ff2d16e974d27711eb37e",
    "ineligible": "8feae1c1f7d6cd71e2cb2a7fedd0da3f51c45779ad2893df6e5c7510ac0c135d",
    "disabled-bit": "555dbc8aaf61cfb6f1e7ade5dbbcb3d9a3aa3018f9c49441856df55bc9f1a604",
}
GATES = {"missing": "0x603", "ineligible": "0x604", "same": "0x605", "service": "0x606",
         "target": "0x606", "invalid-version": "0x607", "size": "0x607", "disabled-bit": "no UPDATE"}
STATUS = {"stock": 0, "change": 0, "restore": 0, "offset": 0, "short": 3, "checksum": 5, "drop": 7}


def read_only(event, args):
    if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
        raise AssertionError("xD scenario attempted a host file write")


def write(flash, offset, *values):
    for value in values:
        flash.write(None, offset, 2, value, None)


class FlashTests(unittest.TestCase):
    def setUp(self):
        from c2re.f810_xd import Flash
        self.flash = Flash
        self.contents = bytes(END)

    def test_bad_width_range_or_alignment(self):
        for off, width in ((-2, 2), (END, 2), (END - 1, 2), (START + 1, 2),
                           (START, 1), (START, 4), (START, 0)):
            with self.subTest(offset=off, width=width):
                flash = self.flash(self.contents)
                with self.assertRaises((ValueError, AssertionError)):
                    flash.read(None, off, width, None)
                with self.assertRaises((ValueError, AssertionError)):
                    flash.write(None, off, width, 0x10, None)
                self.assertEqual(flash.data, self.contents)

    def test_reject_protected_commands(self):
        # The protected tail is absent. Invalid requests must fail before any mutation.
        for off in (0, START - BLOCK, START - 2, END, END + BLOCK):
            for cmd, value in ((0x60, 0xd0), (0x20, 0xd0), (0x10, 0x1234)):
                with self.subTest(offset=off, command=cmd):
                    flash = self.flash(self.contents)
                    with self.assertRaises((ValueError, AssertionError)):
                        write(flash, off, cmd, value)
                    self.assertEqual(flash.data, self.contents)
                    self.assertFalse(flash.erases)
                    self.assertFalse(flash.program)

    def test_command_order(self):
        for commands in ((0xd0,), (0x20, 0xd0), (0x10, 0x1234), (0x60, 0xd0, 0x10, 0x1234)):
            with self.subTest(commands=commands):
                flash = self.flash(self.contents)
                with self.assertRaises((ValueError, AssertionError)):
                    write(flash, START, *commands)
                self.assertEqual(flash.data, self.contents)
        flash = self.flash(self.contents)
        write(flash, START, 0x60)
        with self.assertRaises((ValueError, AssertionError)):
            write(flash, START + BLOCK, 0xd0)
        flash = self.flash(self.contents)
        write(flash, START, 0x60)
        with self.assertRaises((ValueError, AssertionError)):
            flash.read(None, START, 2, None)

    def test_last_application_sector(self):
        source = bytearray(self.contents)
        flash = self.flash(source)
        last = END - BLOCK
        write(flash, last, 0x60, 0xd0, 0x20, 0xd0)
        self.assertEqual(flash.read(None, 0, 2, None), 0x80)
        write(flash, last, 0x10, 0x1234)
        write(flash, 0, 0xff)
        self.assertEqual(flash.read(None, last, 2, None), 0x1234)
        self.assertEqual(flash.read(None, END - 2, 2, None), 0xffff)
        self.assertEqual(flash.data, bytes(last) + b"\x34\x12" + b"\xff" * (BLOCK - 2))
        self.assertEqual(source, self.contents)
        with self.assertRaises((ValueError, AssertionError)):
            write(flash, last + 4, 0x10, 7)


class ScenarioTests(unittest.TestCase):
    def test_isolated_xd_scenarios(self):
        from c2re.f810 import PACKAGE

        original = PACKAGE.read_bytes()
        self.assertEqual(sha256(original).hexdigest(), PACKAGE_HASH)
        stock = original[512:]
        self.assertEqual(len(stock), END)
        change = bytearray(stock)
        for offset in (0x288eb0, 0x400040, 0x7cffc0):
            change[offset] ^= 1
        dropped = bytearray(stock)
        dropped[0x288eb0] ^= 1
        dropped[0x280000:0x280002] = b"\xff\xff"
        outputs = {}
        for name, reference in TRACES.items():
            with self.subTest(case=name):
                worker = subprocess.run([sys.executable, "-B", str(HERE), "--case", name],
                                        capture_output=True, timeout=120)
                self.assertEqual(worker.returncode, 0, worker.stderr.decode(errors="replace"))
                self.assertEqual(worker.stderr, b"")
                row = json.loads(worker.stdout)
                self.assertEqual(row["case"], name)
                self.assertEqual(row["gate"], GATES.get(name, "0x608"))
                self.assertEqual(row.get("status"), STATUS.get(name))
                self.assertTrue(row["workarounds"]["MIPS sparse return"])
                source = change if name == "restore" else stock
                result = {"drop": dropped, "change": change}.get(name, stock)
                if name != "disabled-bit":
                    self.assertEqual(row["source"], sha256(source).hexdigest())
                self.assertEqual(row["after"], sha256(result).hexdigest())
                self.assertEqual(row["mode"], "array")
                changed = {"change": [40, 64, 124], "restore": [40, 64, 124], "drop": [40]}
                sectors = changed.get(name, [])
                self.assertEqual(row["erased"], sectors)
                self.assertEqual(row["halfwords"], {str(s): 32768 for s in sectors})
                self.assertEqual(row["fault"], 0x280000 if name == "drop" else None)
                if STATUS.get(name) == 0:
                    boot = row["bootstrap"]
                    self.assertEqual((boot["stop"], boot["bytes"]), ("0x80010000", 0x217d40))
                    self.assertEqual(boot["sha256"], sha256(result[START:START + 0x217d40]).hexdigest())
                    self.assertEqual(row["stages"][-1], [4, 117, 117, 0])
                    self.assertEqual(row["events"][-2], ["ui", "0x60d"])
                    self.assertEqual(row["file"][4], ["seek", 140 if name == "offset" else 132])
                else:
                    self.assertNotIn("bootstrap", row)
                    if name in STATUS:
                        self.assertEqual(row["events"][-1], ["notify", "0x102e"])
                trace = json.dumps([row.get(k) for k in TRACE], sort_keys=True, separators=(",", ":"))
                self.assertEqual(sha256(trace.encode()).hexdigest(), reference)
                outputs[name] = row
                print(name, row["gate"], row.get("status"), row["erased"], row["after"], flush=True)
        self.assertEqual(PACKAGE.read_bytes(), original)
        if {"stock", "change", "restore"} <= outputs.keys():
            self.assertEqual(outputs["change"]["after"], outputs["restore"]["source"])
            self.assertEqual(outputs["restore"]["after"], outputs["stock"]["after"])


if __name__ == "__main__":
    if sys.argv[1:2] == ["--case"]:
        from c2re.f810_xd import case

        if sys.argv[2] not in TRACES:
            raise ValueError("Unknown xD case")
        sys.addaudithook(read_only)
        print(json.dumps(case(sys.argv[2])))
    else:
        unittest.main()
