#!/usr/bin/env python3
"""Create a SHA-256 evidence inventory from files in a local directory, no uploads."""
from pathlib import Path
import hashlib

def main():
    directory=Path(input('Evidence directory: ').strip().strip('"')).expanduser()
    if not directory.is_dir():print('Not a directory');return
    out=Path(input('New output manifest path [evidence_sha256.txt]: ').strip() or 'evidence_sha256.txt').expanduser()
    if out.exists():print('Will not overwrite existing manifest');return
    files=sorted(p for p in directory.rglob('*') if p.is_file() and not p.is_symlink())
    if len(files)>1000:print('Limit is 1,000 files. Narrow evidence folder');return
    records=[]
    for f in files:
        if f.resolve()==out.resolve():continue
        if f.stat().st_size>500_000_000:print('Skip >500 MB',f);continue
        h=hashlib.sha256()
        with f.open('rb') as src:
            for part in iter(lambda:src.read(1024*1024),b''):h.update(part)
        records.append(f'{h.hexdigest()}  {f.relative_to(directory)}')
    out.write_text('\n'.join(records)+'\n',encoding='utf-8')
    print('Wrote hashes for',len(records),'files:',out)
if __name__=='__main__':main()
