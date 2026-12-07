#!/usr/bin/env python3
"""Build suggested read-only tshark/Wireshark filters without launching live capture."""
from pathlib import Path
import ipaddress

def main():
    print('1) HTTP  2) DNS  3) TLS  4) TCP retransmissions  5) Host IP  6) TCP port')
    c=input('Choose [1-6]: ').strip()
    fixed={'1':'http','2':'dns','3':'tls','4':'tcp.analysis.retransmission'}
    if c in fixed:flt=fixed[c]
    elif c=='5':
        try:flt='ip.addr == '+str(ipaddress.ip_address(input('IPv4/IPv6 address: ').strip()))
        except ValueError:print('Invalid IP');return
    elif c=='6':
        try:
            port=int(input('TCP port: '));assert 1<=port<=65535
        except (ValueError,AssertionError):print('Invalid port');return
        flt=f'tcp.port == {port}'
    else:print('Unknown option');return
    print('Wireshark display filter:',flt)
    print('tshark example: tshark -r "capture.pcapng" -Y "'+flt+'" -c 50')
    print('Use only existing authorised captures; no live capture starts.')
if __name__=='__main__':main()
