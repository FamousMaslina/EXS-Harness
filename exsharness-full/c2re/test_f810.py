"""MIPS backend regressions with synthetic programs and optional stock checks."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.f810 import Image, PACKAGE, SCRATCH, SIZE, STACK, controls, execute, validate

BASE = 0x80010000


def program(*words):
    # Test-only image. The production loader always requires the complete pinned input.
    image = object.__new__(Image)
    image.layout = (("test", BASE, BASE+4*len(words), 0),)
    image.data = struct.pack("<"+"I"*len(words), *words)
    return image


class Mips(unittest.TestCase):
    def test_return_delay_slot(self):
        image = program(0x03e00008, 0x0085102d)  # jr ra / daddu v0,a0,a1
        result = execute(image, BASE, args=[0x7fffffff, 2])
        self.assertEqual(result["registers"]["v0"], "0x80000001")
        self.assertEqual(result["instructions"], 2)

    def test_store_delay_slot_executes_target_once(self):
        image = program(0x3c048001, 0x24020000, 0x14440002, 0xac821000, 0, 0x24420001, 0x03e00008, 0)
        result = execute(image, BASE, ram=[(BASE+4096, 4)], data=[(BASE+4096, bytes([255])*4)],
                         reads=[(BASE+4096, 4)])
        self.assertEqual(result["registers"]["v0"], "0x1")
        self.assertEqual(result["readback"], ["00000000"])
        self.assertEqual(result["recent"].count(hex(BASE+20)), 1)

    def test_alias_and_endian(self):
        image = program(0xac850000, 0x03e00008, 0x8c820000)
        result = execute(image, BASE, ram=[(SCRATCH, 4)], args=[0xa1000000, 0x12345678],
                         reads=[(SCRATCH, 4)])
        self.assertEqual(result["readback"], ["78563412"])
        self.assertEqual(result["registers"]["v0"], "0x12345678")

    def test_page_edges(self):
        image = program(0x8c820000, 0x03e00008, 0)
        with self.assertRaises(RuntimeError):
            execute(image, BASE, ram=[(SCRATCH, 3)], args=[SCRATCH])
        with self.assertRaises(RuntimeError):
            execute(image, BASE, args=[0xff124000])
        with self.assertRaises(RuntimeError):
            execute(program(0xac820000, 0x03e00008, 0), BASE, args=[BASE])

    def test_fail_closed(self):
        image = program(0x1000ffff, 0)
        with self.assertRaisesRegex(RuntimeError, "budget"):
            execute(image, BASE, limit=10)
        for opts in (dict(ram=[(BASE, 4)]), dict(ram=[(SCRATCH, 4), (0xa1000000, 1)]),
                     dict(ram=[(0x82000000, 1)]), dict(data=[(SCRATCH, b"a")]),
                     dict(reads=[(SCRATCH, 1)]), dict(args=[0]*5), dict(stack=STACK-1),
                     dict(limit=0), dict(stops=(BASE,)), dict(stops=(BASE+8,))):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                execute(image, BASE, **opts)

    def test_pinned_input(self):
        with self.assertRaises(ValueError):
            validate(bytes(512))
        data = bytearray(SIZE)
        data[4:11] = b"SU-525\0"
        struct.pack_into("<I", data, 20, SIZE-512)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            validate(data)

    def test_image_bounds(self):
        image = program(1, 2)
        self.assertEqual(image.offset(BASE+4, 4), 4)
        for start, n in [(BASE-1, 1), (BASE, 0), (BASE+4, 5), (BASE+8, 1)]:
            with self.assertRaises(ValueError):
                image.read(start, n)


@unittest.skipUnless(PACKAGE.is_file(), "Optional F810 package absent")
class Stock(unittest.TestCase):
    def test_application(self):
        image = Image()
        alternate = Image(alternate=True)
        self.assertEqual(image.offset(0x8008d000, 4), 0x80200)
        self.assertEqual(alternate.offset(0x8008d000, 4), 0x50200)
        self.assertEqual(image.read(0x80281e58, 16), b"A:\\FPUPDATE.DAT\0")
        with self.assertRaises(ValueError):
            alternate.read(0x801f6490, 4)
        self.assertEqual(controls(image)["iso_table"]["labels"][1:], ["80", "100", "200", "400", "800"])


class Peripheral(unittest.TestCase):
    def test_order_and_exhaustion(self):
        image = program(0x8c820000, 0x08000141, 0, *([0]*132))
        image.layout = (("selector", 0x800002ec, 0x800002ec+len(image.data), 0),)
        options = dict(args=[0xff124000], stops=(0x80000504,))
        read = ("read", 0xff124000, 4, 37)
        result = execute(image, 0x800002ec, io=[read], **options)
        self.assertEqual(result["registers"]["v0"], "0x25")
        for io in [[read, read], [("write", *read[1:])], [("read", 0xff12402c, 4, 0)]]:
            with self.assertRaises(RuntimeError):
                execute(image, 0x800002ec, io=io, **options)

    @unittest.skipUnless(PACKAGE.is_file(), "Optional F810 package absent")
    def test_board(self):
        from c2re.f810_board import board
        result = board(Image())
        self.assertEqual([x["overlay"] for x in result["boot"]].count("alternate"), 2)
        self.assertEqual(result["automation"]["ids"], [17, 12, 22, 24])
        self.assertEqual(len(result["iso"]), 24)


if __name__ == "__main__":
    unittest.main()
