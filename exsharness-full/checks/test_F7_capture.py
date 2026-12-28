"""Full F810 still setup. Descriptor addresses stay opaque, including the second phase."""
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


class StillSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = replay("--capture", 140)

    def test_resources_and_positive_control(self):
        r = self.report
        self.assertIs(r["physical"], False)
        self.assertTrue(r["workarounds"]["MIPS stale stop PC"])
        self.assertEqual(r["positive_control"], [[
            ["0x800a16dc", "write", "0xff102010", "0x3107ff"],
            ["0x800a16dc", "write", "0xff102010", "0x3207ff"]]])
        self.assertEqual(len(r["resources"]), 7)
        for group, row in enumerate(r["resources"]):
            extra = group in (4, 5)
            self.assertEqual(row["group"], group)
            self.assertEqual(row["ptr"], "0x80275a48" if extra else "0x80275940")
            self.assertEqual(row["record"], [0, 0xa037dc00 if extra else 0xa1cdf400,
                                              0xc08000, 4096, 4096, 3080])
        self.assertEqual({key: int(row["registers"]["v0"], 16) for key, row in r["controls"].items()},
                         {"5-6": 1, "6-7": 0, "7-6": 0, "7-7": 1})

    def test_native_setup_only(self):
        cases = self.report["cases"]
        self.assertEqual(len(cases), 8)
        for fixed in ("fixed", "mapped"):
            for size, geometry in ((1, [2848, 2136]), (2, [2048, 1536])):
                for sensitivity in (6, 7):
                    key = f"{size}-{sensitivity}-{fixed}"
                    row = cases[key]
                    self.assertEqual((row["size"], row["geometry"]), (size, geometry))
                    self.assertEqual(row["iso"], 800 if sensitivity == 7 else 400)
                    self.assertEqual(row["gain_index"], 6 if key.endswith("7-mapped") else 5)
                    self.assertEqual(row["calibration_selector"], "0x2521" if sensitivity == 7 else "0x251e")
                    self.assertEqual(row["limit"], 0 if sensitivity == 7 else {1: 18, 2: 31}[size])
                    self.assertEqual(row["resource"], [0xa1cdf400, 0xc08000, 4096, 4096, 3080])
                    self.assertEqual(row["transfer"], [0xa1cdf400, 0xa28e7400, 0x8017ce70, 0xa1cdf400,
                                                       2048 * 1540 * 2, 0xa1ce1400, 2048 * 1540 * 2])
                    self.assertEqual(row["phases"], [[49, 2048, 144, 1540]] * 2)
                    self.assertEqual(row["stages"]["0x8019f7dc"]["a0"], 9)
                    self.assertNotIn("0x800d6b00", row["stages"])
                    self.assertEqual(len(row["mmio"]), 102)
                    self.assertEqual(row["mmio"], cases[f"1-{sensitivity}-{fixed}"]["mmio"])
                a, b = [cases[f"{size}-{iso}-{fixed}"]["mmio"] for iso in (6, 7)]
                diffs = [(x, y) for x, y in zip(a, b) if x != y]
                self.assertEqual(len(diffs), 0 if fixed == "fixed" else 2)
                for x, y in diffs:
                    self.assertEqual(x[:3], y[:3])
                    self.assertEqual(x[1:], ["write", "0xff102058", "0x100001db"])
                    self.assertEqual(y[3], "0x10000284")
        # Compare original stage registers, command bytes and ordered I/O. Ignore new metadata.
        keys = ("iso size geometry gain_index fixed_context limit resource transfer command "
                "phases serial record calibration_selector calibration_value mmio").split()
        comparable = {key: {k: row[k] for k in keys} for key, row in cases.items()}
        for key, row in cases.items():
            comparable[key]["stages"] = {
                pc: {k: stage[k] for k in ("result", "a0", "a1", "sp", "s0", "steps", "evr")}
                for pc, stage in row["stages"].items()}
        self.assertEqual(sha256(json.dumps(comparable, sort_keys=True).encode()).hexdigest(),
                         "7571ce3b267cf2b93793b9fcec565e54636bf8c23a7d69a31e6f746f27f3f6f2")


class Refusals(unittest.TestCase):
    def test_malformed_site_delay_slot_and_unmapped(self):
        for action in ("--bad-address", "--bad-width", "--delay", "--unmapped"):
            with self.subTest(action=action):
                worker = subprocess.run([sys.executable, "-B", str(HERE), action],
                                        timeout=20, capture_output=True)
                self.assertEqual(worker.returncode, 1, worker.stderr.decode(errors="replace"))
                self.assertIn(b"capture refusal", worker.stderr)
                if action == "--delay":
                    self.assertIn(b"MIPS delay-slot", worker.stderr)


def reject(action):
    from unittest.mock import patch
    from c2re.f810 import Image
    from c2re.f810_capture import Trial, SITES

    machine = Trial(Image())
    try:
        if action == "--bad-address":
            # The stock SW at 0x800a1654 expects V1 to contain 0xff10200c.
            machine.run(0x800a1654, saved={3: 0xff102010})
        elif action == "--bad-width":
            # LHU V1,2(A0) is not a valid high-I/O word site even with a matching address.
            with patch.dict(SITES, {0xa1660: 12}):
                machine.run(0x800a1660, 0xff10200a, end=0x800a1664)
        elif action == "--delay":
            # The NOP immediately after JR RA may never be a stop boundary.
            machine.run(0x800a1658, end=0x800a165c)
        else:
            # LW V0,0x7e64(V0) with an unmapped synthetic base outside all descriptors.
            machine.run(0x80174ca4, saved={2: 0x81100000}, end=0x80174ca8)
    except (AssertionError, ValueError, RuntimeError) as error:
        print("capture refusal", error, file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1:] == ["--capture"]:
        sys.addaudithook(isolated)
        from c2re.f810_capture import run

        print(json.dumps(run()))
    elif sys.argv[1:] and sys.argv[1] in ("--bad-address", "--bad-width", "--delay", "--unmapped"):
        reject(sys.argv[1])
    else:
        unittest.main()
