#!/usr/bin/env python3
"""Inspect ZIP or TAR members and suspicious paths without extracting anything."""
from pathlib import Path,PurePosixPath
import zipfile,tarfile

def suspicious(name):
    p=PurePosixPath(name.replace('\\','/'))
    return p.is_absolute() or '..' in p.parts

def main():
    p=Path(input('ZIP/TAR/TAR.GZ file path: ').strip().strip('"')).expanduser()
    if not p.is_file() or p.stat().st_size>300_000_000:print('Missing or oversized archive');return
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            entries=z.infolist()
            print('ZIP entries:',len(entries))
            for i in entries[:100]:print(i.filename[:180],i.file_size,'bytes','[SUSPICIOUS PATH]' if suspicious(i.filename) else '')
            total=sum(i.file_size for i in entries)
    elif tarfile.is_tarfile(p):
        with tarfile.open(p,'r:*') as t:
            entries=t.getmembers()
            print('TAR entries:',len(entries))
            for i in entries[:100]:print(i.name[:180],i.size,'bytes','[SUSPICIOUS PATH]' if suspicious(i.name) or i.issym() or i.islnk() else '')
            total=sum(i.size for i in entries)
    else:print('Not ZIP or TAR');return
    print('Total uncompressed member bytes:',total)
    print('No files were extracted. Treat unexpected paths and links with caution.')
if __name__=='__main__':main()
