"""Opt-in native SX745 SD dispatch. Synthetic blocks, no device access."""
from hashlib import sha256
import sys
import unittest

import unicorn as u
from test_Z1 import EDITION, STOCK

sys.path.insert(0, str(EDITION))
from c2re import z2
from c2re.z2_media import Media, R0, SP, LR, PC, STACK


READ, WRITE = 0x37730, 0x3781C
BUFFER, END = 0x11F70000, 0x1FFFF0
ROUTES = {0x37FB8, 0x37FC8, 0x3829C, 0x382F8, 0x3CD64, 0x3CE14}


class Drive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        image = z2.read_image()
        if sha256(image).hexdigest() != STOCK:
            raise ValueError("Requires the stock 1.02 application")
        cls.window = bytes(65536) + image[96:].ljust(0x1F0000, b"\xff")

    def boot(self, case="ordinary"):
        self.card = Media(case, self.window, b"")
        self.cpu, self.put = self.card.machine(90)
        self.route = []

        def trace(cpu, pc, size, data):
            if pc in ROUTES:
                self.route.append(pc)

        self.cpu.hook_add(u.UC_HOOK_BLOCK, trace)

    def call(self, pc, *args):
        self.route.clear()
        cpu = self.cpu
        for i, value in enumerate(args):
            cpu.reg_write(R0 + i, value)
        cpu.reg_write(LR, END)
        z2.run_arm(cpu, pc, END, timeout=1_000_000, count=50000)
        self.assertEqual(cpu.reg_read(PC), END)
        self.assertEqual(cpu.reg_read(SP), STACK)
        return int.from_bytes(cpu.reg_read(R0).to_bytes(4, "little"), "little", signed=True)

    def test_native_selection_and_negative_control(self):
        self.boot()
        self.assertEqual(self.call(0xEC250), 11)
        self.assertEqual(int.from_bytes(self.cpu.mem_read(0x1FC04F0, 4), "little"), 11)
        for pc, reject in ((READ, 0x37FB8), (WRITE, 0x37FC8)):
            self.assertEqual(self.call(pc, 1, 1, BUFFER, 1), -3)
            self.assertEqual(self.route, [reject])
        self.assertEqual((self.card.reads, self.card.writes), (0, 0))

    def test_dispatch_and_lock(self):
        self.boot()
        data = b"A" * 512 + b"B" * 512
        self.cpu.mem_write(BUFFER, data)
        lba = self.card.sectors - 2
        self.assertEqual(self.call(WRITE, 11, lba, BUFFER, 2), 1)
        self.assertEqual(self.route, [0x382F8, 0x3CE14])
        self.assertEqual(self.card.get(lba) + self.card.get(lba + 1), data)
        self.put(0x1FD3D4F, 255, 1)
        self.cpu.mem_write(BUFFER, bytes(len(data)))
        self.assertEqual(self.call(WRITE, 11, lba, BUFFER, 2), -14)
        self.assertEqual(self.route, [0x382F8])
        self.assertEqual(self.call(READ, 11, lba, BUFFER, 2), 1)
        self.assertEqual(self.route, [0x3829C, 0x3CD64])
        self.assertEqual(self.cpu.mem_read(BUFFER, len(data)), data)
        self.assertEqual((self.card.reads, self.card.writes), (2, 2))

    def test_error_bit_returns_minus_ten(self):
        self.boot("root error")
        self.assertEqual(self.call(READ, 11, 65, BUFFER, 1), -10)
        self.assertEqual(self.route, [0x3829C, 0x3CD64])
        self.assertTrue(self.card.hit)
        self.boot("write error")
        self.card.new_blocks = 512
        before = self.card.blocks.copy()
        self.assertEqual(self.call(WRITE, 11, 8192, BUFFER, 1), -10)
        self.assertEqual(self.route, [0x382F8, 0x3CE14])
        self.assertTrue(self.card.hit)
        self.assertEqual(self.card.blocks, before)

    def test_reject_out_of_bounds(self):
        for pc in (READ, WRITE):
            for lba, count in ((0, 1), (8192, 0), (8192, 129), (8190 * 8 - 1, 2)):
                with self.subTest(pc=hex(pc), lba=lba, count=count):
                    self.boot()
                    before = self.card.blocks.copy()
                    with self.assertRaises((ValueError, AssertionError)):
                        self.call(pc, 11, lba, BUFFER, count)
                    self.assertEqual(self.card.blocks, before)
                    self.assertEqual((self.card.reads, self.card.writes), (0, 0))


if __name__ == "__main__":
    unittest.main()
