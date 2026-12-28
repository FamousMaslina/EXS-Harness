"""Full F810 model and display checks from f810-model/results.json and display.json."""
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


class IdentityTests(unittest.TestCase):
    def test_paired_model_gates(self):
        result = replay("--models", 120)
        self.assertEqual(result["original"], "509e16596b9c321504e82d0bb4b068818b261f154083b1e3541b2c54d1aea362")
        self.assertEqual(result["alternate"], "d09d60eb80059a8eb28be524bedae4afb1ec3e7debd867f71a435acaa5b07564")
        original, alternate = "0000000030373431", "0000000030373432"
        rows = result["cases"]
        self.assertEqual(len(rows), 10)
        for i, (serial, tag) in enumerate((("Y-741", "0741"), ("Y-742", "0742"))):
            expected = [(False, original, "0x604", 0),
                        (True, original, "0x606" if i else "0x608", 0),
                        (True, alternate, "0x608" if i else "0x606", 0),
                        (True, None, "0x603", 2),
                        (True, "0300000030373431", "0x606", 10)]
            for row, gate in zip(rows[i * 5:i * 5 + 5], expected):
                with self.subTest(serial=serial, gate=gate):
                    self.assertEqual((row["serial"], row["derived"]), (serial, tag))
                    self.assertEqual((row["ac"], row["header"], row["screen"], row["status"]), gate)
                    trace = [["open", r"A:\FPUPDATE.DAT"]]
                    if gate[1]:
                        trace += [["read", 0, 132, 132], ["close"]]
                    self.assertEqual(row["trace"], trace)
                    self.assertEqual((row["erases"], row["programs"]), ([], {}))
        self.assertEqual(result["offline_only"], [
            dict(size=132, error=3, screen="0x607", erases=[], programs={}),
            dict(size=133, error=5, screen="0x607", erases=[], programs={}),
        ])

    def test_service_version_and_date(self):
        result = replay("--display", 60)
        date = [2040, 2, 29, 23, 59]
        controls = [[date, 1]]
        for i in range(5):
            earlier = date.copy()
            earlier[i] -= 1
            controls.append([earlier, 0])
        self.assertEqual(result["date"], controls)
        self.assertEqual(result["versions"], [
            dict(flag=0, update=[":VER. 1.00"], manual="1.54", message="0xc41c"),
            dict(flag=255, update=[":VER. 1.54"], manual="1.54", message="0xc41c"),
        ])


if __name__ == "__main__":
    if sys.argv[1:] in (["--models"], ["--display"]):
        from unittest.mock import patch

        sys.addaudithook(isolated)
        from c2re.f810_model import models, display
        from c2re.f810_confirm import Probe

        original_start = Probe.start
        observed = []

        def observe_buffers(machine, *args, **kwargs):
            serial = machine.get(0x802af370 + 0x11b, 5)
            settings = machine.get(0x802af370 + 0x1bc, 3)
            identity = machine.get(0x802f5090, 6)
            observed.append((serial, settings, identity))
            return original_start(machine, *args, **kwargs)

        first = (b"Y-741", b"\x01\x54\x00", b"\x01\x540741")
        second = (b"Y-742", b"\x01\x54\x00", b"\x01\x540742")
        with patch.object(Probe, "start", observe_buffers):
            if sys.argv[1] == "--models":
                report = models()
                expected = [first] * 5 + [second] * 7
            else:
                report = display()
                expected = [first, (first[0], b"\x01\x54\xff", first[2])]
        if observed != expected:
            raise AssertionError(("Unexpected serial, EVR version or identity before startup", observed))
        print(json.dumps(report))
    else:
        unittest.main()
