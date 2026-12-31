#!/usr/bin/env python3
"""No driver may use a fixed address of memory that the kernel hands out.

macOS gets what the UEFI memory map calls free below 4 GiB, less board.toml's owned_memory_outside_reserved. A driver that writes to a
fixed place in there writes into somebody's page. Scan for page-aligned hexadecimal literals in driver sources. This cannot detect computed
addresses or prove firmware and DMA ownership. Known non-buffer literals are documented below.
"""
import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import liuqin_variant  # noqa: E402
RAM = liuqin_variant.ram()
MAP = liuqin_variant.memory_map_path(ROOT, RAM)
SOURCES = ('package', 'drivers', 'hal')
NOT_BUFFERS = {
    ('drivers/ShengUfs/NativeUfs.cpp', 0x9c900000): 'a translation that is only checked, and only with wifi=2',
    ('drivers/ShengUfs/NativeUfs.cpp', 0xc0000000): 'the block of an identity map',
    ('drivers/ShengUfs/NativeUfs.cpp', 0xd0000000): 'a translation that is only checked',
    ('drivers/ShengUfs/NativeUfs.cpp', 0xdead0000): 'the mark of a check that took too long',
    ('hal/ShengAudioPlugIn.c', 0x90000000): 'the opcode of adrp',
    ('drivers/QcomDwc3/QcomUcsi.h', 0xdbe70000): "a mask of the USB-C controller's notifications",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experimental-8gb', action='store_true',
                        help='expect the optional low DDR patch; does not apply it')
    args = parser.parse_args()
    rows = liuqin_variant.memory_map_rows(MAP)
    board = liuqin_variant.board_for(ROOT, RAM)
    try:
        ranges = liuqin_variant.low_memory_ranges(rows, board, RAM, args.experimental_8gb)
    except ValueError as error:
        sys.exit(str(error))
    if not ranges:
        print('handed out below 4 GiB: none (0 MiB)')
        return
    errors, used = [], set()
    for folder in SOURCES:
        for path in sorted((ROOT / folder).rglob('*')):
            name = path.relative_to(ROOT).as_posix()
            if path.suffix not in ('.c', '.cpp', '.h', '.hpp', '.inc') or '/tests/' in name or name.endswith(('Tests.c', 'Tests.cpp')):
                continue
            text = re.sub(r'//[^\n]*|/\*.*?\*/', lambda m: '\n' * m[0].count('\n'), path.read_text(errors='replace'), flags=re.S)
            for match in re.finditer(r'\b0[xX]0*([0-9a-fA-F]{8})(?:u|U)?(?:l|L){0,2}\b', text):
                value = int(match[1], 16)
                if value & 0xfff or not any(low <= value < high for low, high in ranges):
                    continue
                if (name, value) in NOT_BUFFERS:
                    used.add((name, value))
                    continue
                line = text.count('\n', 0, match.start()) + 1
                errors.append(f'{name}:{line}: {value:#x} is memory the kernel hands out')
    errors += [f'{name}: {value:#x} is no longer there; take it off the list' for name, value in sorted(set(NOT_BUFFERS) - used)]
    print('handed out below 4 GiB: ' + ', '.join(f'{low:#x}-{high:#x}' for low, high in ranges) +
          f' ({sum(high - low for low, high in ranges) >> 20} MiB)')
    if errors:
        sys.exit('\n'.join(errors))
    print('no unlisted page-aligned address literal found in driver sources')


main()
