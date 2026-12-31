#!/usr/bin/env python3
"""Exercise both 8 GB maps without modifying the checkout or building firmware."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from liuqin_variant import REPO, board_for, low_memory_ranges, memory_map_path, memory_map_rows


class LowMemoryTest(unittest.TestCase):
    def setUp(self):
        self.board = board_for(REPO, '8')
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = memory_map_path(self.root, '8')
        self.path.parent.mkdir(parents=True)
        self.stock = memory_map_path(REPO, '8').read_text().encode()
        self.path.write_bytes(self.stock)
        self.patch = (REPO / 'variants/8gb/experimental-low-ddr.patch').read_bytes()
        self.apply()
        self.rows = memory_map_rows(self.path)

    def apply(self, *options):
        subprocess.run(['git', '-c', 'core.autocrlf=false', 'apply', '--no-index', *options, '-'],
                       cwd=self.root, input=self.patch, check=True)

    def test_opt_in_and_rollback(self):
        with self.assertRaisesRegex(ValueError, 'descriptors'):
            low_memory_ranges(self.rows, self.board, '8')
        ranges = low_memory_ranges(self.rows, self.board, '8', True)
        self.assertEqual(len(ranges), 5)
        self.assertEqual(sum(b - a for a, b in ranges), 67520 * 16384)
        self.apply('-R')
        self.assertEqual(self.path.read_bytes(), self.stock)
        stock = memory_map_rows(self.path)
        self.assertEqual(low_memory_ranges(stock, self.board, '8'), [])
        with self.assertRaisesRegex(ValueError, 'descriptors'):
            low_memory_ranges(stock, self.board, '8', True)

    def test_high_guard_has_no_holes(self):
        for rows in (self.rows, memory_map_rows(memory_map_path(REPO, '8'))):
            cursor = 0x837400000
            for _, a, size, attrs in sorted(rows, key=lambda row: row[1]):
                if a + size <= 0x837400000 or a >= 0x840000000:
                    continue
                self.assertEqual(a, cursor)
                self.assertEqual((attrs[0], attrs[3]), ('AddMem', 'Reserv'))
                cursor += size
            self.assertEqual(cursor, 0x840000000)

    def test_board_clipping_cannot_hide_an_overrun(self):
        for index, (name, a, size, attrs) in enumerate(self.rows):
            if not name.startswith('HLOS '):
                continue
            with self.subTest(name=name):
                bad = self.rows.copy()
                bad[index] = (name, a, size + 0x4000, attrs)
                with self.assertRaisesRegex(ValueError, 'descriptors'):
                    low_memory_ranges(bad, self.board, '8', True)

    def test_excluded_page(self):
        self.board['payload']['adt']['owned_memory_outside_reserved'].append('0xbb000000:0x4000')
        with self.assertRaisesRegex(ValueError, 'ranges'):
            low_memory_ranges(self.rows, self.board, '8', True)

    def test_12gb_not_eligible(self):
        rows = memory_map_rows(memory_map_path(REPO, '12'))
        board = board_for(REPO, '12')
        ranges = low_memory_ranges(rows, board, '12')
        self.assertEqual(sum(b - a for a, b in ranges), 1129 << 20)
        with self.assertRaisesRegex(ValueError, 'requires LIUQIN_RAM_GB=8'):
            low_memory_ranges(rows, board, '12', True)


if __name__ == '__main__':
    unittest.main()
