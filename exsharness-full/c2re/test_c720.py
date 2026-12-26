"""C-720 contracts. No test opens hardware or executes the adjustment utility."""
import sys
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.c720 import Images, PACKAGE, ROOT, BOOT, SDRAM, call, unpack
from c2re.c720_update import Flash, PORT, SIZE, replay
from c2re.c720_usb import (request, vendor, validate_status, inspect, probe, exchange_for,
                            CSW, HEADER, CBW, M66291)
from c2re.st20 import Bus, CPU, decode, listing, RETURN


class Contracts(unittest.TestCase):
    def test_prefix_signed_and_alignment(self):
        self.assertEqual(decode(bytes.fromhex("60bf")), (2, 11, -1))
        self.assertEqual(decode(bytes.fromhex("2020202420202122272340")), (11, 4, BOOT+0x12730))
        self.assertIn("0x40000000", next(listing(bytes.fromhex("600e"), BOOT)))
        for data in (b"", b"\x60", b" "*40):
            with self.assertRaises(ValueError):
                decode(data)

    def check_cj(self, code, offset, a, start=0x40010000):
        data = bytes.fromhex(code)
        self.assertEqual(decode(data), (len(data), 10, offset))
        b, c = 0xc00c3000, 0xc0181000
        cpu = CPU(Bus([(start, data)], []), start, 0xc01ff000, a, b, c)
        end = (start + len(data) + (0 if a else offset)) & 0xffffffff
        cpu.run(end, limit=1)
        self.assertEqual((cpu.a, cpu.b, cpu.c), (b, c, a) if a else (a, b, c))
        self.assertEqual((cpu.pc, cpu.w, cpu.steps, list(cpu.trace)), (end, 0xc01ff000, 1, [start]))

    def test_cj_taken_preserves_stack(self):
        for code, offset in [("a4", 4), ("29ad", 157), ("60ac", -4), ("a0", 0)]:
            with self.subTest(code=code):
                self.check_cj(code, offset, 0)
        self.check_cj("60ac", -4, 0, start=0)

    def test_cj_fallthrough_rotates_stack(self):
        for a in (1, 0x80000000, 0xffffffff):
            for code, offset in [("29ad", 157), ("60ac", -4), ("a0", 0)]:
                with self.subTest(a=a, code=code):
                    self.check_cj(code, offset, a)

    def test_watchdog_and_fault_discard(self):
        for data in (b"\x60\x0e", b"\xff", b"\x30", b"\xe0"):
            bus = Bus([(0, data)], [(256, 64)])
            with self.assertRaises(RuntimeError):
                CPU(bus, 0, 256, 1).run(RETURN, 16)
            with self.assertRaises(ValueError):
                bus.read(0, 1)

    def test_memory_boundaries(self):
        bus = Bus([(0, b"abcd")], [(4, 4)])
        for action in (lambda: bus.put(0, b"a"), lambda: bus.read(3, 2),
                       lambda: bus.access(0, 5, 2), lambda: bus.span(5, 1, "execute"),
                       lambda: Bus([(0, b"abcd")], [(1, 16)])):
            with self.assertRaises(ValueError):
                action()

    def test_lane_edges(self):
        data = bytes(range(48))
        block = unpack(data)
        self.assertEqual(block[:16]+block[-16:], data[:16]+data[-16:])
        self.assertEqual(block[16:20], bytes([238, 236, 239, 237]))
        for data in (bytes(32), bytes(49)):
            with self.assertRaises(ValueError):
                unpack(data)

    def test_nor_rejects_bad_sequences(self):
        flash = Flash(bytes(SIZE))
        for addr, value in [(PORT, 0xd0), (PORT+4, 0x70), (PORT, 0x12)]:
            with self.assertRaises(ValueError):
                flash.transfer(0, addr, 2, value)
        flash.transfer(0, PORT, 2, 0x20)
        with self.assertRaises(ValueError):
            flash.transfer(0, BOOT+2, 2, 0xd0)
        self.assertEqual(flash.raw, bytes(SIZE))

    def test_bulk_transport(self):
        cbw = request(1, bytes.fromhex("120000002400"), 36, True)
        self.assertEqual(cbw.hex(), "55534243010000002400000080000612000000240000000000000000000000")
        self.assertEqual(vendor(0xc2, 4096).hex(), "c20000000000000010000000")
        for raw in (b"", CSW.pack(b"USBS", 2, 0, 0), CSW.pack(b"USBS", 1, 1, 0),
                    CSW.pack(b"USBS", 1, 0, 1), CSW.pack(b"USBC", 1, 0, 0)):
            with self.assertRaises(ValueError):
                validate_status(raw, 1, 0)
        with self.assertRaises(ValueError):
            vendor(0xc1, 12)

    def test_spti_layout(self):
        import ctypes
        from c2re.c720_windows import packet, PassThrough
        self.assertEqual(ctypes.sizeof(PassThrough), 56 if ctypes.sizeof(ctypes.c_void_p) == 8 else 44)
        buf, head = packet(2, vendor(0xc0, 12), 12, HEADER.pack(12, 1, 0x1001, 1))
        self.assertEqual((head.offset, head.direction, head.cmdlen), (128, 0, 12))
        self.assertEqual(buf[128:140], HEADER.pack(12, 1, 0x1001, 1))
        with self.assertRaises(ValueError):
            packet(2, bytes(12), 12, bytes(12))

    def test_service_exchange(self):
        def string(s):
            return bytes([len(s)+1])+(s+"\0").encode("utf-16le")
        body = bytes(31)+string("OLYMPUS")+string("C720UZ")+string("1036")+string("test")
        class Mock:
            def write(self, ep, data, timeout):
                if len(data) == 31:
                    _, self.tag, self.size, _, _, _, cmd = CBW.unpack(data)
                    self.cmd = cmd[0]
                    self.residue = 0
                elif data != HEADER.pack(12, 1, 0x1001, 1):
                    raise AssertionError("Unexpected OUT")
                return len(data)

            def read(self, ep, size, timeout):
                if size == 13:
                    return CSW.pack(b"USBS", self.tag, self.residue, 0)
                data = {0x12: bytes(8)+b"OLYMPUS C720UZ          1036",
                        0xc2: HEADER.pack(12+len(body), 2, 0x1001, 1)+body,
                        0xc3: HEADER.pack(12, 3, 0x2001, 1)}[self.cmd]
                self.residue = size-len(data)
                return data
        log = []
        self.assertEqual(probe(exchange_for(Mock(), log), True)["info"]["model"], "C720UZ")
        self.assertEqual(len(log), 4)

    def test_shared_id_is_insufficient(self):
        with self.assertRaises(ValueError):
            probe(lambda *a: bytes(8)+b"OLYMPUS "+bytes(20), True)
        with self.assertRaises(ValueError):
            M66291().transfer(0, 0x40100044, 2, None)


@unittest.skipUnless(PACKAGE.exists(), "C-720 ZIP unavailable")
class OriginalImages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.images = Images()

    def test_identity_fail_closed(self):
        from c2re import c720
        with patch.object(c720, "PIN", {"S0031001.bin": (131072, "bad")}):
            with self.assertRaisesRegex(ValueError, "identity"):
                Images()

    def test_native_sum_and_mutation(self):
        bus = self.images.bus_with_code()
        data = bytearray(self.images.boot)
        for expected in [0, 1]:
            bus.put(SDRAM, data)
            self.assertEqual(call(bus, 0x8000182c, [SDRAM, SDRAM, len(data)]).a, expected)
            data[0] += 1

    def test_updates(self):
        for system, count, stop in [(True, 9, "0x80001968"), (False, 27, "0x400097c0")]:
            result = replay(self.images, system=system)
            self.assertEqual(sum("offset" in e for e in result["events"]), count)
            self.assertEqual(result["execution"]["pc"], stop)
            self.assertEqual(result["led"][-1], "4f0200ff" if system else "4f020005")

    def test_interrupt_status_failure(self):
        with patch.object(Flash, "program", side_effect=ValueError("injected flash failure")):
            with self.assertRaisesRegex(RuntimeError, "injected flash failure"):
                replay(self.images)

    def test_no_live_by_default(self):
        with patch("c2re.c720_usb.live", side_effect=AssertionError):
            self.assertFalse(inspect(self.images, False)["live"])
