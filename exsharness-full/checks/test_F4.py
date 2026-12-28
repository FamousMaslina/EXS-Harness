"""Full F810 calibration checks using synthetic data from f810-calibration/results.json."""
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


class Calibration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = replay("--calibration", 160)

    def test_native_consumers_and_marker(self):
        r = self.report
        self.assertIs(r["physical"], False)
        self.assertIs(r["tail_is_synthetic"], True)
        self.assertEqual(r["pre"], r["post"])
        valid, bad = r["pre"], r["invalid_marker"]
        self.assertIs(valid["valid_marker"], True)
        self.assertIs(bad["valid_marker"], False)
        self.assertEqual([valid["differences"], bad["differences"]], [1, 10705])
        self.assertEqual([valid["iso800_lookup"], bad["iso800_lookup"]], [230, 200])
        self.assertEqual([valid["pixel_before"], bad["pixel_before"]], [4095, 4095])
        self.assertEqual(valid["pixel_after"], (120 + 240 + 360 + 480) // 4)
        self.assertEqual(bad["pixel_after"], 4095)
        for key, good_hash, bad_hash in (
            ("stored_sha", "08c107c273a0417dd437ac8faf3bbd9840cdb3d4dc8daa029bb2f9bd574bdfe8",
             "de83f4f9b06b9eabcfcf26c523925ce20532b6d285d102ab6c428c16c235da4c"),
            ("mirror_sha", "d5d4787b6021a1550987ad6be9f5a047126be3fe417664ded1df4d9b0b789e80",
             "fdc1540f9b0196f2105a990386caa501de7cd752722b0d15427dd4194bd08df7"),
            ("tail_sha", "353e216328e6b243fd9e0bb3dd9a07e043deb03c4cc85ef829e86ed94164af4b",
             "1419577f98deebc1e2b2be1848487ba54585756580b52c744c7061a867d013d2"),
        ):
            self.assertEqual((valid[key], bad[key]), (good_hash, bad_hash))

    def test_boundary_and_tail(self):
        from c2re.f810 import PACKAGE

        image = PACKAGE.read_bytes()
        self.assertEqual(sha256(image).hexdigest(), PACKAGE_HASH)
        payload = bytearray(image[512:])
        self.assertEqual(len(payload), 0x7d0000)
        payload[0x7cffc0] ^= 1
        xd = self.report["xd"]
        self.assertEqual(xd["only_difference"], "0x7cffc0")
        self.assertEqual(xd["payload_sha"], sha256(payload).hexdigest())
        self.assertEqual(xd["tail_sha"], self.report["pre"]["tail_sha"])
        self.assertEqual(xd["erases"], [124])
        self.assertEqual(xd["halfwords"], {"124": 32768})
        self.assertEqual(xd["last_step"], [4, 117, 117, 0])

    def test_service_stops_before_programming(self):
        usb = self.report["usb"]
        self.assertIs(usb["program_calls_stubbed"], True)
        self.assertEqual(usb["requested_blocks"],
                         [[i, 65536, hex(0xa05d0600 + i * 65536)] for i in range(125)])
        self.assertEqual(usb["markers"], [[124, 65534, 2, "8888"], [124, 65520, 4, "00000000"]])


if __name__ == "__main__":
    if sys.argv[1:] == ["--calibration"]:
        import unicorn
        from unittest.mock import patch

        sys.addaudithook(isolated)
        from c2re.f810_calibration import run

        original_write = unicorn.Uc.mem_write
        mapped = []

        def overlaps(address, size):
            address &= 0xffffffff
            return any(address < base + 0x30000 and address + size > base
                       for base in (0x1ffd0000, 0x9ffd0000, 0xbffd0000))

        def observe_mapping(original, count=True):
            def checked(cpu, address, size, perms=unicorn.UC_PROT_ALL, *args, **kwargs):
                if overlaps(address, size):
                    if (address, size, perms) != (0x1ffd0000, 0x30000, unicorn.UC_PROT_READ):
                        raise AssertionError("Synthetic NOR tail requires a read-only mapping")
                    if count:
                        mapped.append(address)
                return original(cpu, address, size, perms, *args, **kwargs)
            return checked

        def observe_write(cpu, address, data):
            if overlaps(address, len(data)):
                raise AssertionError("Host mem_write targeting synthetic NOR tail")
            return original_write(cpu, address, data)

        with (
            patch.object(unicorn.Uc, "mem_map", observe_mapping(unicorn.Uc.mem_map)),
            patch.object(unicorn.Uc, "mem_map_ptr", observe_mapping(unicorn.Uc.mem_map_ptr)),
            patch.object(unicorn.Uc, "mem_protect", observe_mapping(unicorn.Uc.mem_protect, False)),
            patch.object(unicorn.Uc, "mem_write", observe_write),
        ):
            result = run()
        if len(mapped) != 5:
            raise AssertionError("Expected read-only tails for pre, invalid, service, xD and post")
        print(json.dumps(result))
    else:
        unittest.main()
