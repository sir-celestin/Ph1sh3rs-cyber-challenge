#!/usr/bin/env python3
"""Read-only WAV/RIFF inspection: channels, duration, unusual chunks and trailing bytes."""
from pathlib import Path
import struct
import wave
import hashlib

MAX_BYTES = 200*1024*1024

def analyze(path):
    p=Path(path).expanduser()
    if not p.is_file():raise ValueError(f'No such file: {p}')
    if p.stat().st_size > MAX_BYTES:raise ValueError('File larger than 200 MiB limit')
    data=p.read_bytes()
    print(f'File: {p}\nSize: {len(data):,} bytes\nSHA-256: {hashlib.sha256(data).hexdigest()}')
    if len(data)<12 or data[:4] not in (b'RIFF',b'RIFX') or data[8:12]!=b'WAVE':
        print('Not a standard RIFF WAVE file. Try file and ffprobe.');return
    endian='<' if data[:4]==b'RIFF' else '>'
    declared=struct.unpack_from(endian+'I',data,4)[0]+8
    print('Declared RIFF size:',declared,'actual:',len(data),'trailing bytes:',max(0,len(data)-declared))
    pos=12
    while pos+8 <= min(len(data),declared):
        chunk=data[pos:pos+4]
        size=struct.unpack_from(endian+'I',data,pos+4)[0]
        end=pos+8+size
        print(f'Chunk {chunk!r}: offset={pos}, payload={size} bytes')
        if end>len(data) or end>declared:
            print('Chunk claims data beyond RIFF boundary');break
        if chunk not in (b'fmt ',b'data',b'LIST',b'fact',b'JUNK'):
            print('Unusual chunk: inspect separately if relevant to the challenge')
        pos=end+(size&1)
    if data[:4]==b'RIFF':
        try:
            with wave.open(str(p),'rb') as w:
                print(f'Audio: {w.getnchannels()} channels, {w.getframerate()} Hz, {w.getsampwidth()*8}-bit, {w.getnframes()} frames, {w.getnframes()/w.getframerate():.2f}s')
        except (wave.Error, EOFError, ZeroDivisionError) as exc:print('wave module could not decode header:',exc)
    if declared<len(data):print('Hint: bytes after RIFF may represent appended data; inspect a COPY before extracting.')

if __name__=='__main__':
    try:analyze(input('Full WAV file path (e.g. ~/Downloads/sound.wav): ').strip().strip('"'))
    except (OSError,ValueError) as e:print('Error:',e)
