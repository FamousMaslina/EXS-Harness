"""Opt-in C-2 USB classifier, SDK state and ordinary command checks."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.firmware import load_firmware


class USBTests(unittest.TestCase):
    def check_storage(self, row, hidden=False, present=True):
        available = present and not hidden
        calls = ['media init', 'read LBA 0', 'capacity', 'media init'] if present else ['media init'] * 4
        self.assertEqual(row['calls'], [] if hidden else calls)
        self.assertEqual(row['flag'], int(hidden))
        self.assertEqual(row['simulated_present'], present)
        self.assertEqual(row['medium'], 99 if hidden else 1)
        self.assertEqual(row['ready'], int(available))
        sense = '000000' if available else '023a00'
        reply = ('700000000000000a00000000000000000000' if available else
                 '700002000000000a000000003a0000000000')
        self.assertEqual(row['scsi'], dict(
            test_unit_ready=dict(status=int(not available), sense_after=sense, data=[], rc='0x0'),
            request_sense=dict(status=0, sense_after=sense, data=[reply], rc='0x0'),
            read_capacity=dict(status=int(not available), sense_after=sense,
                               data=['00003fff00000200'] if available else [],
                               rc='0x0' if available else '0xfffffffe')))

    def test_paired_study(self):
        from c2re.c2_sdk import study

        ordinary = {'c0/0': 0, 'c0/1': 1, 'c0/2': 0, '12/0': 0, '12/1': 0}
        service = {'c0/0': 1, 'c0/1': 1, 'c0/2': 1, '12/0': 0, '12/1': 0}
        extra_packets = ['00060900000000000000', '00060904000000000000',
                         '00060906000000000000', '00040c0a00000000']
        cases = [(0, 0, 55, 99), (0, 1, 56, 56), (0, 2, 120, 120),
                 (0, 3, 121, 99), (1, 4, 91, None), (1, 5, 91, None)]
        for region in ('global', 'japan'):
            with self.subTest(region=region):
                fw = load_firmware(region)
                result = study(fw)
                records = result['records']
                self.assertEqual([r['input'] for r in records],
                                 ['PAN', 'TMP', 'BIN', 'CAL', 'BNW', 'POL', 'SDK', 'XYZ'])
                for row in records:
                    active = row['input'] == 'SDK'
                    self.assertEqual(row['routes'], service if active else ordinary)
                    self.check_storage(row['storage'], hidden=active)
                before = result['sdk_before_setup']
                self.assertEqual(before['routes'], ordinary)
                self.check_storage(before['storage'])
                failed = result['failed_read_after_sdk']
                self.assertEqual((failed['tag'], failed['flag']), ('SDK', 0))
                self.assertEqual([r['selector'] for r in failed['buttons']], [5, 2, 4, 0, 4, 0])
                changed = result['pan_after_sdk_setup']
                self.assertEqual(changed['tag'], 'PAN')
                self.assertEqual([r['handled'] for r in changed['buttons']], [0] * 6)
                self.assertEqual((changed['setup']['before'], changed['setup']['after']), (1, 1))
                self.assertEqual(changed['routes'], service)
                self.check_storage(changed['storage'], hidden=True)
                self.check_storage(result['absent_control'], present=False)
                self.assertEqual(len(result['extra_setup']), len(cases))
                for row, (status, mode, setting, output) in zip(result['extra_setup'], cases):
                    middle = extra_packets if mode in (1, 2, 3, 4) else []
                    self.assertEqual(row, dict(
                        status=status, mode=mode, setting=setting, before=0, after=1, common=1,
                        output=[] if output is None else [[0, 20], [0, output]],
                        packets=['0001080483', *middle, '0001080480']))
                self.assertEqual(load_firmware(region), fw)


if __name__ == '__main__':
    unittest.main()
