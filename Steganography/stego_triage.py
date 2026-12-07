#!/usr/bin/env python3
"""Read-only local stego/file triage. No extraction, execution or network calls."""
import argparse
import hashlib
import re
import shutil
import struct
import subprocess
from pathlib import Path

MAX_FILE = 100 * 1024 * 1024
PATTERNS = re.compile(rb'(?:csc|flag|picoctf|academy)\{[^\x00\r\n]{1,150}\}', re.I)


def inspect(path):
    if not path.is_file():
        raise ValueError(f'Not a regular file: {path}')
    size = path.stat().st_size
    if size > MAX_FILE:
        raise ValueError('File exceeds 100 MiB triage limit; use specialised tools.')
    data = path.read_bytes()
    print(f'File: {path}\nSize: {size:,} bytes\nSHA256: {hashlib.sha256(data).hexdigest()}')
    sig = 'Unknown'
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        sig = 'PNG'
        pos, iend = 8, None
        while pos + 12 <= len(data):
            length = struct.unpack_from('>I', data, pos)[0]
            typ = data[pos + 4:pos + 8]
            nxt = pos + 12 + length
            if nxt > len(data):
                print('WARNING: invalid or truncated PNG chunk structure')
                break
            if typ == b'IEND':
                iend = nxt
                break
            pos = nxt
        if iend is not None:
            print(f'PNG trailer bytes after IEND: {len(data) - iend}')
            if len(data) > iend:
                print('HINT: investigate trailing bytes; some legitimate files also contain them.')
    elif data.startswith(b'BM'):
        sig = 'BMP'
        if len(data) >= 6:
            declared = struct.unpack_from('<I', data, 2)[0]
            print(f'BMP declared file size: {declared}; actual: {len(data)}')
    elif data.startswith(b'\xff\xd8\xff'):
        sig = 'JPEG'
        i = data.rfind(b'\xff\xd9')
        if i >= 0:
            print(f'JPEG trailer bytes after last EOI: {len(data) - i - 2}')
    elif data.startswith(b'GIF8'):
        sig = 'GIF'
    elif data.startswith(b'PK\x03\x04'):
        sig = 'ZIP archive'
    print('Signature guess:', sig)
    for m in list(PATTERNS.finditer(data))[:10]:
        print(f'Flag-like readable string at byte {m.start()}: {m.group()[:160].decode("ascii", "backslashreplace")}')
    if b'PK\x03\x04' in data and sig != 'ZIP archive':
        offsets = [m.start() for m in list(re.finditer(re.escape(b'PK\x03\x04'), data))[:8]]
        print('Possible embedded ZIP signature offsets (unverified):', offsets)
    for tool, cmd in [('file', ['file', '--', str(path)]),
                      ('exiftool', ['exiftool', str(path)]),
                      ('binwalk', ['binwalk', str(path)])]:
        if not shutil.which(tool):
            print(f'{tool}: not installed (optional)')
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
            print(f'\n[{tool}]')
            out = (res.stdout or res.stderr).strip().splitlines()
            print('\n'.join(out[:25]) or '(no output)')
        except (OSError, subprocess.TimeoutExpired) as err:
            print(f'{tool}: {type(err).__name__}')
    print('\nNo embedded content was executed or extracted. Tool output is only a clue.')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('file', nargs='?', type=Path, help='omit to enter interactive mode')
    args = p.parse_args()
    if args.file:
        try:
            inspect(args.file.expanduser())
        except (OSError, ValueError) as exc:
            p.error(str(exc))
        return
    print('\n=== SANReN Read-Only Stego Triage ===')
    while True:
        try:
            s = input('Local image/file path (Enter to quit): ').strip().strip('"')
            if not s:
                return
            inspect(Path(s).expanduser())
            print('')
        except (OSError, ValueError) as exc:
            print('Error:', exc)
        except (EOFError, KeyboardInterrupt):
            print('\nExiting.')
            return


if __name__ == '__main__':
    main()
