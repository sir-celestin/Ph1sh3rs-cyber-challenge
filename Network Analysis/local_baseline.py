#!/usr/bin/env python3
"""Read-only snapshot of YOUR Kali host and an optional authorised TCP port.

Examples:
  python3 local_baseline.py
  python3 local_baseline.py --port 8765
  python3 local_baseline.py --port 8765 --target 127.0.0.1
No external Python dependencies. On Kali, ip/ss/nmap are optional system tools.
"""
import argparse
import datetime
import ipaddress
import shutil
import socket
import subprocess
from pathlib import Path


def cmd(*args):
    if not shutil.which(args[0]): return f'{args[0]} unavailable\n'
    try:
        proc=subprocess.run(args, capture_output=True, text=True, timeout=12, errors='replace')
        return f'$ {" ".join(args)}\n{proc.stdout}{proc.stderr}\n(exit {proc.returncode})\n'
    except (OSError,subprocess.TimeoutExpired) as exc:
        return f'Failed: {exc}\n'

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--target',default='127.0.0.1',help='Only IPv4/IPv6 loopback addresses permitted by this helper')
    ap.add_argument('--port',type=int,default=8765)
    ap.add_argument('--output-dir',type=Path,default=Path('ad_logs'))
    args=ap.parse_args()
    try:
        if not ipaddress.ip_address(args.target).is_loopback: ap.error('local-only script; use your approved competition tools for remote targets')
    except ValueError: ap.error('target must be a numeric loopback IP address')
    if not 1<=args.port<=65535: ap.error('port must be between 1 and 65535')
    now=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    args.output_dir.mkdir(parents=True,exist_ok=True)
    sections=[f'UTC {now}\nHOST {socket.gethostname()}\nTARGET {args.target}:{args.port}\n',cmd('ip','-br','addr'),cmd('ip','route'),cmd('ss','-tuln'),cmd('systemctl','--failed','--no-pager')]
    if shutil.which('nmap'):
        sections.append(cmd('nmap','-sT','-p',str(args.port),args.target))
    else:
        sections.append('nmap unavailable, skipped\n')
    output=args.output_dir/f'baseline_{now}.txt'
    output.write_text('\n---\n'.join(sections),encoding='utf-8')
    print(f'Local baseline saved: {output}')
    print('Review before sharing: IP addresses, hostnames and process details can be sensitive.')
    return 0

if __name__=='__main__':
    raise SystemExit(main())
