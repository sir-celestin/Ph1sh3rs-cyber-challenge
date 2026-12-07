#!/usr/bin/env python3
"""Sort local file modification times for quick forensic context (not a full timeline)."""
from pathlib import Path
from datetime import datetime,timezone

def main():
    d=Path(input('Folder to inspect: ').strip().strip('"')).expanduser()
    if not d.is_dir():print('Not a directory');return
    entries=[]
    for f in d.rglob('*'):
        if len(entries)>=3000:print('Limit reached');break
        if f.is_symlink() or not f.is_file():continue
        s=f.stat();entries.append((s.st_mtime,s.st_size,f))
    for mtime,size,f in sorted(entries)[:150]:
        print(datetime.fromtimestamp(mtime,timezone.utc).isoformat(),size,f.relative_to(d))
    print('Times are filesystem metadata; preserve original evidence. Showing oldest 150.')
if __name__=='__main__':main()
