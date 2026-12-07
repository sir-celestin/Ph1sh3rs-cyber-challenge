#!/usr/bin/env python3
"""Interactive front end to the bundled offline tshark PCAP summary."""
from pathlib import Path
import subprocess,sys

def main():
    p=Path(input('Full local .pcap/.pcapng file path: ').strip().strip('"')).expanduser()
    if not p.is_file():print('No such capture file');return
    script=Path(__file__).with_name('pcap_summary.py')
    r=subprocess.run([sys.executable,str(script),str(p)],timeout=120)
    print('Summary process exit code:',r.returncode)
if __name__=='__main__':
    try:main()
    except subprocess.TimeoutExpired:print('Timed out after 2 minutes')
