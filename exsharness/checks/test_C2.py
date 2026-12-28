"""Opt-in C-2 synthetic marker, picker, packet and Global display checks."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.firmware import load_firmware


SELECTORS = (0, 5, 2, 4)
LABELS = ('Auto', '100', '200', '400')
PACKETS = ('00040a0300000080', '00040a0300400080', '00040a0300800080', '00040a0300c00080')


class PickerTests(unittest.TestCase):
    def test_parser(self):
        from c2re.c2_sdk import Replay

        sdk, pan = 'OLYMPUS SDK ', 'OLYMPUS PAN '
        for region in ('global', 'japan'):
            fw = load_firmware(region)
            t = Replay(fw)
            for first, second, want in [
                    (sdk, pan, 'SDK'), (pan, sdk, 'PAN'), ('OLYMPUS XYZ ', sdk, 'SDK'),
                    ('OLYMPUS-SDK ', '', 'SDK'), ('OLYMPUS SDKX', '', ''),
                    ('OLYMPUS SDK\0', '', ''), ('OLYMPUS sdk ', '', ''),
                    ('olympus SDK ', '', ''), ('', sdk, 'SDK'), ('', '', '')]:
                with self.subTest(region=region, text=(first, second)):
                    self.assertEqual(t.parse(first, second), want)
            self.assertEqual(t.parse(sdk), 'SDK')
            self.assertEqual(t.parse(pan, result=1), 'SDK')

    def test_decoding_and_picker(self):
        from c2re.c2_sdk import Replay

        for region in ('global', 'japan'):
            fw = load_firmware(region)
            for marker, code in [('PAN', 1), ('TMP', 2), ('BIN', 3), ('CAL', 4),
                                 ('BNW', 5), ('POL', 0), ('SDK', 0), ('XYZ', 0)]:
                with self.subTest(region=region, marker=marker):
                    t = Replay(fw)
                    tag = t.parse(f'OLYMPUS {marker} ')
                    self.assertEqual(tag, '' if marker == 'XYZ' else marker)
                    self.assertEqual(t.decode(tag), code)
                    active = tag == 'SDK'
                    rows = t.picker(tag)
                    self.assertEqual([r['event'] for r in rows], [11, 11, 11, 11, 10, 11])
                    for r, idx in zip(rows, (1, 2, 3, 0, 3, 0) if active else (0,) * 6):
                        self.assertEqual(r['handled'], int(active))
                        self.assertEqual(r['draw'], [LABELS[idx]] if active else [])
                        self.assertEqual(r['selector'], SELECTORS[idx])
                        self.assertEqual(r['base_iso'], (100, 100, 200, 400)[idx])
                        self.assertEqual(r['outgoing'], [PACKETS[idx]] if active else [])
                    setup = t.setup(tag)
                    self.assertEqual((setup['before'], setup['after'], setup['common']),
                                     (0, int(active), 1))
                    self.assertEqual(setup['output'], [[0, 20], [0, 91]] if active else [])
                    self.assertEqual(setup['packets'], ['0001080483', '0001080480'] if active else [])

    def test_formatter_reporting(self):
        from c2re.c2_screen import screen

        fw = load_firmware('global')
        key = 'SPARC register-window'
        for tag in ('PAN', 'SDK'):
            rows = screen(fw, tag)
            self.assertEqual(len(rows), 15)
            for step, row in enumerate(rows):
                with self.subTest(tag=tag, step=step):
                    if tag == 'PAN' or step in (0, 4, 8):
                        self.assertNotIn(key, row['workarounds'])
                    else:
                        self.assertTrue(row['workarounds'][key])

    def test_global_plane(self):
        from c2re.c2_screen import screen

        # Prior isolated formatter run, synthetic 44160-byte plane.
        hashes = (
            'b2cb0dca2b76d93ab22d10293f44bc7224eee02cebc4d21c84132512dfde9f10',
            'c2b4b13ab61944ce44fed5072549f479edb34b2f1c199dcab8d90e06b6492013',
            '647c66dab3424aff685b3246da27199e8d9c47adb2efbb7f28df6ce85dc46632',
            '7f696a3fdddb8a3f136994b198c47b313a388bed51e9b09f744460a1ee911c80')
        events = [0, 11, 11, 11, 11, 10, 10, 10, 10, 11, 0, 15, 11, 11, 10]
        for tag in ('PAN', 'SDK'):
            rows = screen(load_firmware('global'), tag)
            self.assertEqual([r['event'] for r in rows], events)
            active = tag == 'SDK'
            old = 0
            indices = [0, 1, 2, 3, 0, 3, 2, 1, 0, 1, 1, 1, 2, 3, 2] if active else [0] * 15
            for i, (row, idx) in enumerate(zip(rows, indices)):
                with self.subTest(tag=tag, step=i):
                    self.assertEqual(row['routed'], events[i] in (10, 11))
                    self.assertEqual((row['old'], row['selector'], row['index']), (old, SELECTORS[idx], idx))
                    self.assertEqual(row['ret'], int(active))
                    self.assertEqual(row['sha256'], hashes[idx])
                    self.assertEqual(row['writes'], 1794 if active else 0)
                    self.assertEqual(row['labels'], [LABELS[idx]] if idx else [])
                    self.assertEqual(row['indices'], [0, 1, 2] if idx else [0])
                    self.assertEqual(row['packet'], [PACKETS[idx]] if active else [])
                old = SELECTORS[idx]


if __name__ == '__main__':
    unittest.main()
