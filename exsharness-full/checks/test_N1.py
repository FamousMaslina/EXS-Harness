"""Nikon CF driver and notice regression, with an explicit host busy limit."""
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch
import unittest

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] if HERE.parent.name == "checks"
                       else HERE.parents[2] / "exsharness-full"))
from c2re.compactflash import NikonBoard
from c2re.firmware import load_firmware
from c2re.gui import render


# December 17 archived native state-2 notice, initialized RAM and host refresh on E2500.
SCREENS = {
    "e2500": ("0xa127c", "ca46779ad390776909a847a24c83f4467c492c985e4ec48b8abfe6cb3e6ea087"),
    "e4500": ("0xe38d4", "144564204bd03d181668ffba14ddd0086ecc44cb4204a792ae21d6c0f79249e1"),
}
DISK = bytes((i * 37 + i // 512) & 255 for i in range(512 * 16))


class NikonControls(unittest.TestCase):
    def test_notice(self):
        for region, (entry, digest) in SCREENS.items():
            with self.subTest(region=region), patch.object(Path, "write_bytes") as save, \
                    patch("c2re.gui.preview"):
                report = render(load_firmware(region), Path("."))
                self.assertEqual((report["entry"], report["state"]), (entry, 2))
                self.assertIs(report["explicit_grid_refresh"], region == "e2500")
                save.assert_called_once()
                self.assertEqual(sha256(save.call_args.args[0]).hexdigest(), digest)

    def test_sector_and_error_control(self):
        for region in SCREENS:
            with self.subTest(region=region):
                board = NikonBoard(load_firmware(region), DISK)
                self.assertEqual(board.request()["return"], 0)
                self.assertEqual(board.device.words, 256)
                error = board.request(error=True)
                self.assertEqual((error["return"], error["bytes"]), (8, 0))
                self.assertEqual(board.read_sector(5), DISK[5*512:6*512])
                self.assertEqual(board.read_sector(15), DISK[-512:])
                with self.assertRaises(ValueError):
                    board.request(15, 2)
                with self.assertRaises(ValueError):
                    board.request(error=True, stuck_busy=True)
                with self.assertRaises(ValueError):
                    board.request(stuck_busy=1)

    def test_stuck_busy(self):
        for region in SCREENS:
            for lba in (None, 5):
                with self.subTest(region=region, lba=lba):
                    board = NikonBoard(load_firmware(region), DISK)
                    with self.assertRaisesRegex((RuntimeError, ValueError), "(?i)busy"):
                        board.request(lba, stuck_busy=True)
                    self.assertEqual(sum(row[1:] == ("read", "0x800001e", 2, "0x80")
                                         for row in board.device.log), 32)
                    self.assertEqual((board.device.words, board.device.done, board.reads), (0, 0, 0))
                    self.assertEqual(board.cache, {})
                    self.assertEqual(bytes(board.cpu.mem_read(0x04010000, 512)), b"\x6d"*512)
                    for retry in (board.request, lambda: board.read_sector(5)):
                        with self.assertRaisesRegex(RuntimeError, "(?i)fault"):
                            retry()


if __name__ == "__main__":
    unittest.main()
