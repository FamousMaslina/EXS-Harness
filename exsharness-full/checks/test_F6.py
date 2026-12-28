"""Full F810 button, quality and service controls from f810-xd and f810-preserve."""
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
PACKAGE_HASH = "a82afc56eaaecf7b416b09cc760c157d396829932ecc2722e6c6bbe9b3ef36b7"


def isolated(event, args):
    if event == "open":
        if "fpupdate.dat" in str(args[0]).lower():
            raise AssertionError("Unexpected external probe")
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise AssertionError("Unexpected host file write")


def replay(action, timeout):
    worker = subprocess.run([sys.executable, "-B", str(HERE), action],
                            timeout=timeout, capture_output=True)
    if worker.returncode or worker.stderr:
        raise AssertionError((worker.returncode, worker.stderr.decode(errors="replace")))
    result = json.loads(worker.stdout)
    if result["stock"] != PACKAGE_HASH or not result["workarounds"]["MIPS sparse return"]:
        raise AssertionError("Wrong service image or absent sparse return record")
    return result


class DriveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = replay("--controls", 180)

    def test_modes_drive_and_host_adapter(self):
        r = self.report
        self.assertIs(r["physical"], False)
        modes = {"Auto": ("0x101", 0), "P": ("0x108", 6), "S": ("0x109", 7),
                 "A": ("0x10a", 8), "M": ("0x10b", 9)}
        self.assertEqual(set(r["modes"]), set(modes))
        for mode, pair in modes.items():
            row = r["modes"][mode]
            self.assertEqual((row["key"], row["field"]), pair)
            self.assertEqual(row["trace"]["readback"], [pair[1].to_bytes(4, "little").hex()])
            self.assertEqual(row["trace"]["stop"], "0x80255d1c")
        for kind in ("drive", "adapter"):
            rows = r[kind]
            self.assertEqual([x["state"] for x in rows], [1, 2, 2, 2, 2, 7, 0])
            self.assertEqual([x["row"] for x in rows], [6, 1, 4, 4, 5, 7, 1])
            self.assertEqual([x["iso"] for x in rows], [3] * 7 if kind == "drive" else [3, 3, 5, 6, 5, 5, 5])
            self.assertEqual([x["drive"] for x in rows], [0, 0, 1, 2, 1, 1, 1] if kind == "drive" else [0] * 7)
            for i in (2, 3, 4):
                self.assertIn(["message", "0x30c" if kind == "drive" else "0x4327"], rows[i]["events"])
        self.assertEqual(len(r["limits"]), 12)
        self.assertEqual(sha256(json.dumps(r["limits"], sort_keys=True).encode()).hexdigest(),
                         "0aadfdceafa8d609f6b8fc45fee56d5fb0017c7f2d131c6cf0309cd1e5ced403")

    def test_native_renderer_and_host_layouts(self):
        rendering = self.report["rendering"]
        self.assertEqual(len(rendering["native_burst"]), 5)
        self.assertEqual(len(rendering["native_iso"]), 6)
        self.assertEqual([row["selected"] for row in rendering["host_layouts"]], [80, 100, 200, 400, 800])
        self.assertEqual(sha256(json.dumps(rendering, sort_keys=True).encode()).hexdigest(),
                         "7e734ef1724212c690e1da7bbae67875bc3d68eefb56a7ff8252034aee9a24e7")

    def test_service_descriptors_only(self):
        settings = self.report["settings"]
        self.assertIs(settings["actual_storage_read"], False)
        self.assertEqual((settings["stored_base"], settings["secondary_base"],
                          settings["secondary_descriptor_bytes"]), ("0xbfff0000", "0xbfffc000", 8192))
        self.assertEqual((settings["staging_buffer"], settings["staging_bytes"]), ("0xa04cf400", 0x800000))
        self.assertEqual(len(settings["info"]), 2)
        for source, row in enumerate(settings["info"]):
            self.assertEqual(row["entry"], "0x801e5928")
            self.assertEqual(row["stop"], "0x81fff000")
            self.assertEqual(row["registers"]["v0"], "0x0")
            fields = (0x1a0002, 0, 0, 0, 1, source, 0, 0xa000, 256, 0)
            self.assertEqual(row["readback"][0], b"".join(v.to_bytes(4, "little") for v in fields).hex())

    def test_menu_and_mode_reconciliation(self):
        cases = self.report["cases"]
        self.assertEqual(len(cases), 24)
        for row in cases:
            changed = row["iso_code"] == 7 and row["row"] < 3
            expected = [2 if row["aspect"] == 1 else 10, 1] if changed else row["input"]
            self.assertEqual(row["menu_change"], int(changed))
            self.assertEqual(row["menu_result"], expected)
            self.assertEqual(row["mode_result"], [v.to_bytes(4, "little").hex() for v in expected])
        self.assertEqual(sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest(),
                         "0ed520eab0ed2ea2ef79dd946723f9aa43816e2f29b43d051c3ee7d4c37a31a2")

    def test_last_detent_runs_f_action(self):
        rows = self.report["dial"]
        self.assertEqual([row["aspect"] for row in rows], [1, 2])
        for row, original, reduced in zip(rows, (1, 8), (2, 10)):
            self.assertEqual(row["drive_adapter"],
                             [[code, original, 1] for code in (3, 3, 5, 6)] + [[7, reduced, 1]])
            events = row["events"]
            self.assertEqual(events.count(["message", "0x311"]), 1)
            self.assertLess(events.index(["display", "0x110"]), events.index(["message", "0x311"]))


if __name__ == "__main__":
    if sys.argv[1:] == ["--controls"]:
        from unittest.mock import patch

        sys.addaudithook(isolated)
        from c2re.f810_controls import Slider, run

        original_event = Slider.event
        observed = set()

        def watch_detent(machine, *args, **kwargs):
            before = machine.word(0x80307ad4)
            result = original_event(machine, *args, **kwargs)
            aspect = machine.get(0x802f5f44, 1)[0]
            if result["iso"] == 7 and (aspect, before) in ((1, 1), (2, 8)):
                observed.add((aspect, machine.word(0x80307ad4), machine.word(0x80307adc)))
            return result

        with patch.object(Slider, "event", watch_detent):
            report = run()
        if observed != {(1, 2, 1), (2, 10, 1)}:
            raise AssertionError(("Reconciliation must happen before the dial event returns", observed))
        print(json.dumps(report))
    else:
        unittest.main()
