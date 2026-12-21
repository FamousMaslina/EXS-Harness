import sys
import unittest
from argparse import Namespace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.c720 import Images, PACKAGE, ROOT
from c2re.c720_board import Media, startup, metadata, capture
from c2re.c720_usb import fifo_test
from c2re.smartmedia import CardImage


@unittest.skipUnless(PACKAGE.exists(), "C-720 ZIP unavailable")
class C720Board(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.images = Images()

    def test_set_up(self):
        self.assertEqual(startup(self.images)["execution"]["pc"], "0x40012818")
        self.assertIn(31, fifo_test(self.images)["lengths"])

    def test_media(self):
        original = bytes((i*43+i//521)&255 for i in range(512*32))
        image = CardImage(original)
        raw = bytearray(image.raw)
        for lba, byte in [(0, 0), (1, 255), (1, 511), (2, 520)]:
            raw[image.row(lba)*528+byte] ^= 128
        reader = Media(self.images, CardImage(raw, format="raw"))
        for lba in range(3):
            self.assertEqual(reader.read_sector(lba), original[lba*512:(lba+1)*512])
        with self.assertRaises(ValueError):
            reader.read_sector(-1)

    def test_capture_packet(self):
        result = capture(self.images, Namespace(width=1984, height=1488, sensor=None))
        self.assertEqual(result["target"], "0xc0144800")
        with self.assertRaises(ValueError):
            capture(self.images, Namespace(width=1985, height=1488, sensor=None))

    def test_exif(self):
        import hashlib
        data = (ROOT/"PICT0001.JPG").read_bytes()
        if hashlib.sha256(data).hexdigest() != "a6402047cc9863cdca477fbcb726a0ce3ca0729a2c3a14f49301d8799348d876":
            self.skipTest("Independent reference offsets require the original PICT0001.JPG")
        result = metadata(self.images, data)
        self.assertEqual((result["offset"], result["length"]), (4096, 4414))
