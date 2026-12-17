"""Portable tests. No camera packages, compiler, or external tools needed."""
from argparse import Namespace
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from exs_cli import main
from c2re.experiment import execute
from c2re.firmware import load_custom, load_firmware, ROOT, selected, stock_path


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.home = ROOT / "tmp" / ("camera-test-" + uuid4().hex)
        self.home.mkdir(parents=True)
        self.file = self.home / "raw data.bin"
        # retl / add %o0,%o1,%o0
        self.code = bytes.fromhex("81c3e00890020009")
        self.file.write_bytes(self.code)
        self.options = dict(entry=0, stop=None, ram=[], stack=None, arg=[21, 21],
                            data=[], read=[], count=1000, timeout_ms=1000)

    def cli(self, *args, expected=0):
        dest = self.home / uuid4().hex
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = main(["--out", str(dest), *args])
        result = json.loads((dest / "report.json").read_bytes())
        self.assertEqual(status, expected, result.get("error"))
        return result

    def test_custom_run_and_report(self):
        report = self.cli("custom", "--firmware", str(self.file), "--base", "0x4004",
                          "--entry", "0x4004", "--arg", "21", "--arg", "21")
        self.assertEqual(report["result"]["registers"]["o0"], "0x2a")
        self.assertFalse(report["image"]["pinned"])
        self.assertEqual(self.file.read_bytes(), self.code)

    def test_custom_raw_mapping(self):
        self.file.write_bytes(b"test" + self.code)
        fw = load_custom(self.file, base=0x2000, skip=4)
        self.assertEqual(fw.offset(0x2004, 4, package=True), 8)
        self.assertEqual(fw.read(0x2000, 8), self.code)
        for opts in (dict(base=1), dict(base=0xfffffffc), dict(skip=-1), dict(skip=9)):
            with self.assertRaises(ValueError):
                load_custom(self.file, **opts)

    def test_header_and_hash_boundaries(self):
        header = f"LENGTH=8 SX585 VER=v585-76 DVR=1.10 SUM={sum(self.code)}\r\n".encode().ljust(96)
        self.file.write_bytes(header + self.code)
        fw = load_custom(self.file)
        self.assertEqual((fw.base, fw.payload), (0x10000, self.code))
        from unittest.mock import patch
        with patch("c2re.firmware.stock_path", return_value=self.file):
            with self.assertRaisesRegex(ValueError, "identity"):
                load_firmware("e2500")
        self.file.write_bytes(header + self.code[::-1] + b"x")
        with self.assertRaises(ValueError):
            load_custom(self.file)
        self.file.write_bytes(b"LENGTH=bad" + self.code)
        with self.assertRaises(ValueError):
            load_custom(self.file)
        self.assertEqual(load_custom(self.file, image_format="raw").base, 0)

    def test_stock_cannot_be_overridden(self):
        with self.assertRaisesRegex(ValueError, "custom"):
            selected(Namespace(region="global", firmware=self.file, base=None, format="auto", skip=0))
        self.cli("run", "--camera", "custom", "--entry", "0", expected=1)
        self.cli("custom", "--firmware", str(self.file), "--arg", "1", expected=1)

    def test_ram_reads_and_boundary(self):
        # ld [%o0],%o1 / st %o1,[%o0+4] / nop
        self.file.write_bytes(bytes.fromhex("d2020000d222200401000000"))
        opts = dict(self.options, ram=[(0x4000, 4096)], arg=[0x4000], stop=8,
                    data=[("0x4000", "01234567")], read=[(0x4004, 4)])
        result = execute(load_custom(self.file), Namespace(**opts))
        self.assertEqual(result["readback"][0]["bytes"], "01234567")
        self.assertEqual(result["stop"], "0x8")

    def test_invalid_fixtures(self):
        for config in (dict(ram=[(0,4096)]), dict(ram=[(4096,1)]), dict(stack=123),
                       dict(arg=[1]*7), dict(read=[(0,4)]), dict(data=[("0","00")]),
                       dict(entry=8), dict(stop=10), dict(timeout_ms=0)):
            with self.assertRaises(ValueError):
                execute(load_custom(self.file), Namespace(**dict(self.options, **config)))

    def test_unmapped_and_padding_faults(self):
        self.file.write_bytes(bytes.fromhex("d202000081c3e00801000000"))
        for addr in ("0x20", "0x400000"):
            report = self.cli("custom", "--firmware", str(self.file), "--arg", addr, "--entry", "0", expected=1)
            self.assertNotIn("result", report)

    def test_custom_stop_zero_base_and_budget(self):
        # ba . with a nop delay. Neither exhausting the budget nor timing out is success.
        self.file.write_bytes(bytes.fromhex("108000000100000001000000"))
        report = self.cli("custom", "--firmware", str(self.file), "--entry", "0",
                          "--stop", "8", "--count", "20", expected=1)
        self.assertIn("No boundary hit", report["error"])

    def test_installed_nikon_identity(self):
        for key, model, revision in (("e2500","SX585","1.10"), ("e4500","SX584","1.30")):
            if stock_path(key).exists():
                info = load_firmware(key).identity()
                self.assertEqual((info["model"], info["revision"]), (model, revision))
                self.assertEqual(info["header_bytes"], 96)
