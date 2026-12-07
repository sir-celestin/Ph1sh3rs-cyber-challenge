#!/usr/bin/env python3
"""Recover textbook RSA primes from a disclosed Euler totient phi(n).

Given n = p*q and phi = (p-1)*(q-1), we know:
  p + q = n - phi + 1
  discriminant = (p+q)^2 - 4*n = (p-q)^2

Usage:
  python3 leaked_phi.py --demo
  python3 leaked_phi.py --n 187 --phi 160 --e 7 --cipher 142
  python3 leaked_phi.py --n 11413 --phi 11200 --e 3

Works only where n and phi are consistent with RSA constructed from two
primes. This is a learning exercise, not a general-purpose RSA breaker.
"""
import argparse
from math import isqrt
import sys


def recover_factors(n: int, phi: int):
    if n <= 1 or phi <= 0:
        raise ValueError('n must be > 1 and phi must be > 0')
    total = n - phi + 1
    discriminant = total * total - 4 * n
    if discriminant < 0:
        raise ValueError('negative discriminant; n and phi are inconsistent')
    sqroot = isqrt(discriminant)
    if sqroot * sqroot != discriminant:
        raise ValueError('discriminant is not a perfect square; n and phi are inconsistent')
    if (total + sqroot) % 2 or (total - sqroot) % 2:
        raise ValueError('the factor sum and discriminant have incompatible parity')
    p, q = (total + sqroot) // 2, (total - sqroot) // 2
    if min(p, q) <= 1 or p*q != n or (p-1)*(q-1) != phi:
        raise ValueError('recovered factors do not reproduce the RSA modulus/totient')
    return p, q, total, discriminant


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--demo', action='store_true', help='run textbook example n=187, phi=160, e=7, ciphertext=142')
    parser.add_argument('--n', type=int, help='RSA modulus')
    parser.add_argument('--phi', type=int, help='Euler totient, assumed leaked')
    parser.add_argument('--e', type=int, help='RSA public exponent; optional')
    parser.add_argument('--cipher', '--c', type=int, dest='cipher', help='ciphertext integer; needs --e')
    args=parser.parse_args()
    if args.demo:
        if any(v is not None for v in (args.n, args.phi, args.e, args.cipher)):
            parser.error('--demo cannot be combined with --n, --phi, --e or --cipher')
        n, phi, e, ciphertext = 187, 160, 7, 142
    else:
        if args.n is None or args.phi is None:
            parser.error('provide --n and --phi, or run --demo')
        n, phi, e, ciphertext = args.n, args.phi, args.e, args.cipher
    if ciphertext is not None and e is None:
        parser.error('--cipher requires --e')
    try:
        p, q, total, disc = recover_factors(n, phi)
    except ValueError as error:
        print(f'Error: {error}', file=sys.stderr)
        return 2
    print(f'n   = {n}')
    print(f'phi = {phi}')
    print(f'S = n - phi + 1 = {total}')
    print(f'D = S^2 - 4*n  = {disc}')
    print(f'p = {p}')
    print(f'q = {q}')
    if e is not None:
        try:
            d = pow(e, -1, phi)
        except ValueError:
            print('No modular inverse: e and phi are not coprime.', file=sys.stderr)
            return 2
        print(f'e = {e}')
        print(f'd = {d}')
        if ciphertext is not None:
            if not (0 <= ciphertext < n):
                print('Ciphertext must satisfy 0 <= ciphertext < n.', file=sys.stderr)
                return 2
            print(f'ciphertext = {ciphertext}')
            print(f'plaintext integer = {pow(ciphertext, d, n)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
