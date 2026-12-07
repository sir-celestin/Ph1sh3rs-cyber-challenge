#!/usr/bin/env python3
"""Offline local dependency check across categories."""
import sys,shutil,importlib.util,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
print('Python:',sys.version.split()[0])
for name in ('PIL','numpy'):
    print(('READY' if importlib.util.find_spec(name) else 'MISSING')+' Python package: '+name)
for name in ('file','readelf','objdump','ffmpeg','ffprobe','exiftool','nmap','tshark','steghide','binwalk','zsteg','gdb','checksec','jadx','apktool','adb','john','hashcat','git','gh'):
    print(('READY' if shutil.which(name) else 'OPTIONAL/MISSING')+' system tool: '+name)
manifest=json.loads((ROOT/'manifest.json').read_text())
print('Categories:',len(manifest['categories']),'Python scripts:',sum(len(c['scripts']) for c in manifest['categories']))
