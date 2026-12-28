"""Full F810 startup and confirmation. Expected states from f810-confirm/results.json."""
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


class Confirmation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = replay("--confirm", 140)

    def test_startup_and_probe(self):
        r = self.report
        self.assertIs(r["physical"], False)
        self.assertEqual(r["length"], 132)
        self.assertEqual(r["probe"], "509e16596b9c321504e82d0bb4b068818b261f154083b1e3541b2c54d1aea362")
        clear = r["startup"]
        self.assertEqual((clear["entry"], clear["stop"], clear["instructions"]),
                         ("0x8008d000", "0x8008d024", 255134))
        self.assertEqual(clear["readback"], ["00000000"] * 3)
        self.assertTrue(clear["workarounds"]["MIPS stale stop PC"])

    def test_resources_and_native_handlers(self):
        text = self.report["resources"]
        self.assertEqual(text["10"][0][2], "FIRMWARE UPGRADE OK?")
        self.assertTrue(text["11"][0][2].endswith(" CANCEL"))
        self.assertEqual(text["14"][1][2], "HAS BEEN CANCELED.")
        screens = self.report["screens"]
        self.assertEqual(screens["0x608"]["versions"], [":VER. 1.54", ":VER. 1.01"])
        self.assertEqual(screens["0x608"]["highlight"], list(range(23, 31)))
        self.assertEqual(screens["0x609"]["highlight"], list(range(15, 19)))
        self.assertEqual(screens["0x60a"]["resources"], [1, 16, 17])
        # Include every glyph placement and native handler address.
        self.assertEqual(sha256(json.dumps(text, sort_keys=True).encode()).hexdigest(),
                         "69cbfffc4857f6e6f4bd7c23b1eab61a1807fe5e109288ea1dc65887e2cc6aba")
        self.assertEqual(sha256(json.dumps(screens, sort_keys=True).encode()).hexdigest(),
                         "e17535efab7b10745cc93e730457256942ebc05d24d47c67c740bc48aa11834a")

    def test_key_sequences_and_preflight(self):
        expected = {
            "cancel-opening": ([8], "0x602", 0),
            "default-cancel": ([3, 8], "0x602", 0),
            "back-at-choice": ([3, 3, 8], "0x602", 0),
            "right-restores-cancel": ([3, 4, 3, 8], "0x602", 0),
            "back-at-warning": ([3, 4, 5, 8], "0x602", 0),
            "empty-payload": ([3, 4, 5, 6, 8], "0x607", 3),
            "padded-payload": ([3, 4, 5, 6, 8], "0x607", 5),
            "no-adapter": ([8], "0x604", 0),
            "no-file": ([8], "0x603", 2),
            "same-version": ([8], "0x605", 0),
            "wrong-model": ([8], "0x606", 0),
        }
        cases = self.report["cases"]
        self.assertEqual(set(cases), set(expected))
        for name, (columns, final, status) in expected.items():
            with self.subTest(case=name):
                row = cases[name]
                self.assertEqual(row["events"][21], ["ui", "0x601"])
                self.assertEqual([e[-1] for e in row["events"][23:] if e[0] == "input"], columns)
                self.assertEqual(row["events"][-2], ["ui", final])
                self.assertEqual(row["status"], status)
                self.assertEqual((row["erases"], row["programs"], row["queue"]), ([], {}, []))
                seen = ["0x8013d728", "0x801cd6b0"] if status in (3, 5) else []
                if status == 5:
                    seen.append("0x801cd754")
                self.assertEqual(row["entered"], seen)
        # Compare the full file, key, task, callback and notification trace.
        self.assertEqual(sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest(),
                         "7ed28e79ff8335a41280f4d4674143d219b4af03340b6d01ff166dac925e0fd4")


if __name__ == "__main__":
    if sys.argv[1:] == ["--confirm"]:
        sys.addaudithook(isolated)
        from c2re.f810_confirm import run

        print(json.dumps(run()))
    else:
        unittest.main()
