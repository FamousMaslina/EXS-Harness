"""CF transport, isolation, custom MMIO and firmware-backed regression checks."""
from argparse import Namespace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.compactflash import ASIC, CF, CompactFlash, DRIVERS, NikonBoard
from c2re.experiment import execute
from c2re.firmware import ROOT, Firmware, load_firmware, stock_path


class TransferTests(unittest.TestCase):
    def test_custom_script(self):
        # ld [%o0],%o1 / st %o1,[%o0+4] / retl / nop
        code = bytes.fromhex("d2020000d222200481c3e00801000000")
        image = Firmware("custom", ROOT/"test.bin", code, code, 0, "raw")
        args = Namespace(entry=0, stop=None, stack=None, ram=[], data=[], arg=[0x500000],
                         read=[], count=1000, timeout_ms=1000)
        read = ["read", "0x500000", "4", "0x22"]
        write = ["write", "0x500004", "4", "0x22"]
        args.mmio = [read, write]
        self.assertEqual(len(execute(image, args)["mmio"]["trace"]), 2)
        for events in ([write], [read], [read,write,write], [read,write[:-1]+["12"]]):
            args.mmio = events
            with self.assertRaises(ValueError):
                execute(image, args)

    def test_strict_protocol(self):
        disk = b"\xff"*512
        for bad in (b"", disk[:-1], bytearray(disk)):
            with self.assertRaises(ValueError):
                CompactFlash(bad)
        card = CompactFlash(disk)
        for offset, size in ((CF+2, 2), (CF+0x1e, 4), (ASIC+0xe2c, 4), (ASIC+0x930, 4)):
            with self.assertRaises(ValueError):
                card.read(offset, size)
        for offset, value in ((CF+0x1c, 0xe030), (CF+8, 0), (ASIC+0xe2c, 0x1103)):
            with self.assertRaises(ValueError):
                card.write(None, offset, 4, value)
        card.write(None, CF+8, 4, 0x101)
        with self.assertRaises(ValueError):
            card.write(None, CF+0x10, 4, 0)

    def test_drivers_and_fat(self):
        from c2re.board import C2Board
        from c2re.card_checks import demo_disk
        from c2re.fat import FatVolume
        fixture = bytes((i*69) & 255 for i in range(1258))
        disk = demo_disk(fixture, bits=16, mbr=True)
        for key in DRIVERS:
            if not stock_path(key).exists():
                continue
            fw = load_firmware(key)
            with self.assertRaises(ValueError):
                C2Board(fw, None)
            board = NikonBoard(fw, disk)
            self.assertEqual(board.request(error=True)["return"], 8)
            self.assertEqual(board.request()["bytes"], 512)
            self.assertEqual(board.request(511, 2)["bytes"], 1024)
            self.assertEqual(board.read_sector(512), disk[512*512:513*512])
            volume = FatVolume(board.read_sector, board.device.sectors)
            files = volume.list_files()
            self.assertEqual([volume.read_file(x) for x in files], [fixture]*2)
            with self.assertRaises(ValueError):
                board.request(len(disk)//512)
            board.fault = ValueError()
            with self.assertRaises(RuntimeError):
                board.read_sector(512)
