#!/usr/bin/env python3
"""Interactive educational textbook RSA and known phi helper; no dependency beyond Python."""
from math import gcd,isqrt

def num(prompt):
    s=input(prompt).strip().lower()
    return int(s,16) if s.startswith('0x') else int(s)

def main():
    print('1) RSA with provided p and q\n2) Recover factors if BOTH n and phi(n) are given\n3) Convert integer plaintext to bytes')
    mode=input('Choose [1-3]: ').strip()
    if mode=='3':
        m=num('Integer message (decimal or 0xHEX): ')
        if m<0:print('Negative integer');return
        print(m.to_bytes(max(1,(m.bit_length()+7)//8),'big'));return
    if mode=='1':
        p=num('p: ');q=num('q: ');e=num('e: ')
        if p<2 or q<2 or p==q:raise ValueError('Require two distinct primes >1')
        n=p*q;phi=(p-1)*(q-1)
    elif mode=='2':
        n=num('n: ');phi=num('phi(n): ');e=num('e: ')
        total=n-phi+1;disc=total*total-4*n
        if disc<0 or isqrt(disc)**2!=disc:raise ValueError('n and phi are inconsistent with two-prime RSA')
        p=(total+isqrt(disc))//2;q=(total-isqrt(disc))//2
        if p*q!=n or (p-1)*(q-1)!=phi:raise ValueError('Inconsistent n/phi')
    else:print('Invalid choice');return
    if gcd(e,phi)!=1:raise ValueError('e not invertible modulo phi')
    d=pow(e,-1,phi)
    print('p=',p,'q=',q,'n=',n,'phi=',phi,'private exponent d=',d)
    raw=input('Optional ciphertext integer to decrypt (Enter to skip): ').strip()
    if raw:
        c=int(raw,0) if raw.lower().startswith('0x') else int(raw)
        m=pow(c,d,n)
        print('Plain integer:',m,'bytes:',m.to_bytes(max(1,(m.bit_length()+7)//8),'big'))
    print('WARNING: textbook RSA is educational; this is not a modern general-purpose RSA attack.')
if __name__=='__main__':
    try:main()
    except (ValueError,EOFError,ZeroDivisionError) as e:print('Input error:',e)
