#!/usr/bin/env python3
"""SANReN CTF helper: inspect and optionally repair a simple 24-bit BMP.

Usage: python3 bmp_check_repair.py IMAGE [--repair OUTPUT.bmp]
Only supports uncompressed 24-bit Windows BITMAPINFOHEADER images, including
this lab's damaged DIB-size/pixel-offset fields (0x0000D0BA).
Never overwrites the input or an existing output. No external dependencies.
"""
import argparse
import struct
from pathlib import Path


def inspect(data):
    if len(data) < 54 or data[:2] != b'BM':
        raise ValueError('Not a BMP with at least 54 header bytes.')
    file_size = struct.unpack_from('<I', data, 2)[0]
    offset, dib = struct.unpack_from('<II', data, 10)
    width, height, planes, bpp, compression, image_size = struct.unpack_from('<iiHHII', data, 18)
    print(f'Actual file size:       {len(data)} bytes')
    print(f'Declared file size:     {file_size} bytes')
    print(f'Pixel offset (0x0A):   {offset} ({offset:#x})')
    print(f'DIB size (0x0E):        {dib} ({dib:#x})')
    print(f'Width (0x12):           {width} pixels')
    print(f'Height (0x16):          {height} pixels')
    print(f'Planes / bit depth:     {planes} / {bpp}')
    print(f'Compression:            {compression}')
    print(f'Declared image bytes:   {image_size}')
    if not (width > 0 and height != 0 and planes == 1 and bpp == 24 and compression == 0):
        raise ValueError('Only uncompressed 24-bit BMPs with valid dimensions/planes are supported.')
    if dib not in (40, 0xD0BA):
        raise ValueError('Unsupported DIB size; investigate manually.')
    if offset == 0xD0BA:
        print('WARNING: lab corruption marker in pixel offset; assuming 54 bytes (no palette/gap).')
        effective_offset = 54
    elif 54 <= offset <= len(data):
        effective_offset = offset
    else:
        raise ValueError('Invalid pixel offset; investigate manually.')
    if dib == 0xD0BA:
        print('WARNING: lab corruption marker in DIB size; assuming 40 bytes.')
    row_raw = width * 3
    stride = ((width * bpp + 31) // 32) * 4
    available = len(data) - effective_offset
    inferred, remainder = divmod(available, stride)
    signed_height = -inferred if height < 0 else inferred
    print(f'Bytes per pixel:        {bpp // 8}')
    print(f'Bytes per row (raw):    {row_raw}')
    print(f'Row padding:            {stride - row_raw}')
    print(f'Bytes per row (padded): {stride}')
    print(f'Available pixel bytes:  {available}')
    print(f'Declared height needs:  {stride * abs(height)} bytes')
    print(f'Inferred height:        {signed_height} pixels')
    print(f'Extra partial-row bytes:{remainder}')
    if abs(height) != inferred:
        print('WARNING: declared and inferred height differ.')
    if file_size != len(data):
        print('WARNING: declared and actual file sizes differ.')
    if image_size not in (0, available):
        print('WARNING: declared image size differs from available data.')
    if remainder:
        print('WARNING: partial row or trailing data; height inference uncertain.')
    if image_size == 0:
        print('NOTE: zero image size is legal for BI_RGB, but cannot corroborate the inferred height.')
    if not inferred or inferred > 0x7fffffff:
        raise ValueError('Inferred height is not representable as a valid BMP height.')
    # Conservative repair: require independent header size agreement and complete rows.
    safe = file_size == len(data) and image_size == available and not remainder
    if safe:
        print('Candidate height bytes: ' + struct.pack('<i', signed_height).hex(' '))
    print('Inference assumes all bytes after the pixel offset are pixel rows, not appended data.')
    return effective_offset, signed_height, safe


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('image', nargs='?', help='BMP input file (extension not required)')
    parser.add_argument('--repair', metavar='OUTPUT', help='write a repaired copy; input unchanged')
    args = parser.parse_args()
    if args.image is None:
        interactive()
        return
    try:
        source = Path(args.image).expanduser()
        data = source.read_bytes()
        offset, height, safe = inspect(data)
        if args.repair:
            if not safe:
                raise ValueError('Repair declined: file size, image size or row alignment does not corroborate inference.')
            result = bytearray(data)
            struct.pack_into('<II', result, 10, offset, 40)
            struct.pack_into('<i', result, 22, height)
            output = Path(args.repair)
            with output.open('xb') as f:
                f.write(result)
            print(f'Repaired copy: {output}; original unchanged.')
    except (OSError, ValueError, struct.error) as exc:
        parser.exit(1, f'Error: {exc}\n')


def interactive():
    print('\n=== SANReN BMP Header Inspector ===')
    print('Only uncompressed 24-bit Windows BMPs. Never overwrites the original.')
    while True:
        try:
            name = input('BMP path (Enter to quit): ').strip().strip('\"')
            if not name:
                return
            original = Path(name).expanduser()
            data = original.read_bytes()
            offset, height, safe = inspect(data)
            if not safe:
                print('No automatic repair offered: safety checks failed.\n')
                continue
            answer = input('Create a repaired COPY? [y/N]: ').strip().lower()
            if answer not in ('y', 'yes'):
                print('No changes made.\n')
                continue
            proposed = str(original.with_name(original.stem + '_repaired.bmp'))
            target_name = input(f'Output path [{proposed}]: ').strip() or proposed
            target = Path(target_name).expanduser()
            if target.resolve() == original.resolve():
                raise ValueError('Refusing to overwrite the original input.')
            result = bytearray(data)
            struct.pack_into('<II', result, 10, offset, 40)
            struct.pack_into('<i', result, 22, height)
            with target.open('xb') as f:
                f.write(result)
            print(f'Repaired COPY written to {target}.\n')
        except (OSError, ValueError, struct.error) as e:
            print(f'Error: {e}\n')
        except (EOFError, KeyboardInterrupt):
            print('\nExiting.')
            return


if __name__ == '__main__':
    main()
