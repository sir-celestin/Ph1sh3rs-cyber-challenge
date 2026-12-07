#!/usr/bin/env python3
"""CTF crypto utilities: safely decode hex text and calculate textbook RSA numbers.

No external dependencies. It does not crack modern well-generated RSA keys.
Example: python3 rsa_hex_helper.py rsa --p 11 --q 17 --e 7 --message 65
Example: python3 rsa_hex_helper.py hex --input private_key.hex --output recovered.pem
"""
import argparse
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    rsa = sub.add_parser('rsa', help='Textbook RSA calculations with supplied primes (training only)')
    rsa.add_argument('--p', type=int, required=True, help='First prime')
    rsa.add_argument('--q', type=int, required=True, help='Second prime')
    rsa.add_argument('--e', type=int, required=True, help='Public exponent')
    rsa.add_argument('--message', type=int, help='Optional plaintext integer for encryption')
    rsa.add_argument('--cipher', type=int, help='Optional ciphertext integer for decryption')
    hx = sub.add_parser('hex', help='Decode a hexadecimal file to bytes (e.g., PEM text)')
    hx.add_argument('--input', type=Path, required=True)
    hx.add_argument('--output', type=Path, required=True)
    args=p.parse_args()
    if args.command=='hex':
        try:
            raw=''.join(args.input.read_text(encoding='utf-8').split())
            result=bytes.fromhex(raw)
            with args.output.open('xb') as f: f.write(result)
        except (ValueError, OSError) as exc:
            p.exit(1,f'Error: {exc}\n')
        print(f'Decoded {len(result)} bytes into {args.output} (do not share private keys).')
        return 0
    if min(args.p,args.q)<2 or args.p==args.q:
        p.error('p and q must be distinct integers >=2; verify they are prime')
    n=args.p*args.q
    phi=(args.p-1)*(args.q-1)
    try:
        d=pow(args.e,-1,phi)
    except ValueError:
        p.error('e is not invertible modulo phi; choose coprime values')
    print(f'n={n}\nphi={phi}\ne={args.e}\nd={d}')
    if args.message is not None:
        if not 0<=args.message<n: p.error('message must be in [0,n)')
        print(f'encrypt(message) = {pow(args.message,args.e,n)}')
    if args.cipher is not None:
        if not 0<=args.cipher<n: p.error('cipher must be in [0,n)')
        m=pow(args.cipher,d,n)
        print(f'decrypt(cipher) = {m}')
        bs=m.to_bytes(max(1,(m.bit_length()+7)//8),'big')
        print(f'plaintext_bytes = {bs!r}')
    return 0

if __name__=='__main__':
    raise SystemExit(main())
