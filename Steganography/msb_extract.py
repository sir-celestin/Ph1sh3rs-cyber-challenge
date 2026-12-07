#!/usr/bin/env python3
"""Extract true pixel bit planes from local RGB CTF images (PNG/BMP recommended)."""
import argparse
import itertools
import re
from pathlib import Path

import numpy as np
from PIL import Image

FLAG = re.compile(rb'(?:academy|picoctf|csc|flag)\{[\x20-\x7e]{1,200}?\}', re.I)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', nargs='?', type=Path, help='local image file; omit for interactive prompts')
    parser.add_argument('--bit', type=int, choices=range(8), default=7,
                        help='Source pixel bit: 7=MSB (default), 0=LSB')
    parser.add_argument('--out', type=Path, default=Path('msb_results'))
    parser.add_argument('--all-alignments', action='store_true', help='Try starting bit offsets 0 through 7')
    parser.add_argument('--dump-all', action='store_true', help='Save all candidate byte streams, even without flag matches')
    args = parser.parse_args()
    if args.image is None:
        interactive()
        return
    extract(args)


def extract(args):
    if not args.image.is_file():
        raise ValueError(f'File not found: {args.image}')
    with Image.open(args.image) as im:
        print(f'Image: {im.size[0]} x {im.size[1]}, mode={im.mode}')
        pixels = np.array(im.convert('RGB'), dtype=np.uint8)
    planes = (pixels >> args.bit) & 1
    args.out.mkdir(parents=True, exist_ok=True)
    print(f'Extracting source bit {args.bit} (weight {1 << args.bit})')
    checked = 0
    hits = set()
    for traversal, grid in [('xy', planes), ('yx', planes.transpose(1, 0, 2))]:
        flat = grid.reshape(-1, 3)
        streams = [(name, flat[:, i]) for i, name in enumerate('RGB')]
        for order in itertools.permutations(range(3)):
            name = ''.join('RGB'[i] for i in order)
            selected = flat[:, list(order)]
            streams.append((name + '_interleaved', selected.reshape(-1)))
            streams.append((name + '_planar', selected.T.reshape(-1)))
        for label, bits in streams:
            for packing in ('big', 'little'):
                for skip in (range(8) if args.all_alignments else (0,)):
                    stream = bits[skip:]
                    stream = stream[:len(stream) // 8 * 8]
                    data = np.packbits(stream, bitorder=packing).tobytes()
                    checked += 1
                    tag = f'bit{args.bit}_{traversal}_{label}_{packing}_skip{skip}'
                    matches = list(FLAG.finditer(data))
                    # Save the common RGB candidates for manual inspection too.
                    baseline = traversal == 'xy' and packing == 'big' and skip == 0 and label in ('RGB_planar', 'RGB_interleaved')
                    if matches or args.dump_all or baseline:
                        (args.out / (tag + '.bin')).write_bytes(data)
                    for match in matches:
                        flag = match.group().decode('ascii')
                        if flag not in hits:
                            hits.add(flag)
                            print(f'[MATCH] {flag} | {tag} | byte {match.start()}')
    print(f'Checked {checked} candidate streams; {len(hits)} distinct flag-like matches.')
    print(f'Output directory: {args.out}')
    if not hits:
        print('No flag-like text found. Inspect the baseline streams or try --all-alignments.')


def interactive():
    print('\n=== SANReN Pixel-Bit Extractor ===')
    print('Run on a PNG/BMP you own or were given for an authorised challenge.')
    print('0 = least significant bit (LSB); 7 = most significant bit (MSB).')
    while True:
        try:
            name = input('Image path (Enter to quit): ').strip().strip('\"')
            if not name:
                return
            bit_text = input('Pixel bit [0] (0-7): ').strip()
            bit = int(bit_text) if bit_text else 0
            if bit not in range(8):
                raise ValueError('Bit must be from 0 to 7.')
            align = input('Try all 8 bit alignments? [y/N]: ').strip().lower() == 'y'
            out = input('Output folder [msb_results]: ').strip() or 'msb_results'
            opts = argparse.Namespace(image=Path(name).expanduser(), bit=bit,
                                      out=Path(out).expanduser(), all_alignments=align,
                                      dump_all=False)
            extract(opts)
            print('\nFinished. Check saved candidate streams if needed.\n')
        except (OSError, ValueError) as e:
            print(f'Error: {e}')
        except (EOFError, KeyboardInterrupt):
            print('\nExiting.')
            return


if __name__ == '__main__':
    main()
