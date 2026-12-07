#!/usr/bin/env python3
"""Offline inspection of pasted API JSON, raw HTTP responses and JWTs.

Does not fetch URLs, verify JWT signatures, or assert a vulnerability exists.
"""
import argparse
import base64
import json
import re
from pathlib import Path

SENSITIVE_KEYS = {'password', 'passwd', 'secret', 'token', 'access_token',
                  'refresh_token', 'api_key', 'authorization', 'private_key'}
ROLE_KEYS = {'role', 'roles', 'is_admin', 'owner_id', 'user_id', 'account_id', 'permissions', 'scope', 'scopes'}


def summarize_json(body):
    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        print('Body is not valid JSON. Check the raw text manually.')
        return
    if isinstance(value, list):
        print(f'JSON array with {len(value)} entries')
        if value and isinstance(value[0], dict):
            print('First entry keys:', ', '.join(sorted(map(str, value[0].keys()))[:40]))
        return
    if not isinstance(value, dict):
        print('JSON scalar:', type(value).__name__)
        return
    keys = sorted(str(k) for k in value)
    print('Top-level JSON keys:', ', '.join(keys[:40]))
    exposed = sorted(set(k.lower() for k in keys) & SENSITIVE_KEYS)
    if exposed:
        print('ATTENTION: sensitive-looking field names:', ', '.join(exposed))
    relevant = sorted(set(k.lower() for k in keys) & ROLE_KEYS)
    if relevant:
        print('Authorization-related field names:', ', '.join(relevant))
    print('This is structural triage, not proof of insecure access.')


def inspect_http(payload):
    header, sep, body = payload.partition('\n\n')
    if not sep:
        header, sep, body = payload.partition('\r\n\r\n')
    if not sep:
        print('No header/body separator. Treating the input as JSON or raw body.')
        summarize_json(payload)
        return
    lines = header.replace('\r', '').splitlines()
    if lines:
        print('Status line:', lines[0][:150])
    headers = {}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    for k in ('content-type', 'access-control-allow-origin', 'access-control-allow-credentials',
              'www-authenticate', 'cache-control'):
        if k in headers:
            print(f'{k}: {headers[k][:160]}')
    if headers.get('access-control-allow-origin') == '*' and headers.get('access-control-allow-credentials', '').lower() == 'true':
        print('CORS HINT: wildcard + credentials combination is invalid for credentialed browser responses.')
    print('\nBody structure:')
    summarize_json(body)


def inspect_jwt(raw):
    token = raw.strip()
    parts = token.split('.')
    if len(parts) != 3 or not all(re.fullmatch('[A-Za-z0-9_-]*', p) for p in parts):
        raise ValueError('Expected a three-part compact JWT-like value, separated by dots.')
    for label, part in (('Header', parts[0]), ('Payload', parts[1])):
        try:
            decoded = base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))
            obj = json.loads(decoded)
            if not isinstance(obj, dict):
                raise ValueError('JWT section is not a JSON object.')
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f'{label} is not decodable JSON.') from exc
        print(f'{label} fields: {", ".join(sorted(obj))}')
        if label == 'Header':
            print('Declared algorithm (NOT verified):', str(obj.get('alg', '<missing>'))[:40])
        else:
            for k in ('iss', 'aud', 'exp', 'nbf', 'iat', 'role', 'scope', 'is_admin'):
                if k in obj:
                    print(f'Claim {k}: {str(obj[k])[:120]}')
    print('WARNING: decoded JWT claims are UNTRUSTED. No signature or expiration validation performed.')


def read_paste():
    print('Paste text. Type END alone on its own line to finish (nothing is sent anywhere).')
    rows = []
    while True:
        line = input()
        if line == 'END':
            break
        if sum(map(len, rows)) + len(line) > 100_000:
            raise ValueError('Input limit is 100,000 characters.')
        rows.append(line)
    return '\n'.join(rows)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--json', help='JSON string for offline inspection')
    p.add_argument('--jwt', help='JWT-like string for offline decoding (never transmitted)')
    p.add_argument('--file', type=Path, help='local file containing HTTP or JSON response')
    a = p.parse_args()
    try:
        if a.jwt:
            inspect_jwt(a.jwt)
        elif a.json:
            summarize_json(a.json)
        elif a.file:
            if a.file.stat().st_size > 100_000:
                raise ValueError('Input file too large.')
            inspect_http(a.file.read_text(encoding='utf-8', errors='replace'))
        else:
            interactive()
    except (OSError, ValueError) as exc:
        p.error(str(exc))


def interactive():
    print('\n=== SANReN Offline API Response Inspector ===')
    while True:
        try:
            print('1) Paste API JSON  2) Paste HTTP response  3) Paste JWT  4) Quit')
            choice = input('Choose [1-4]: ').strip()
            if choice == '4' or not choice:
                return
            if choice == '3':
                inspect_jwt(input('Paste JWT (never sent anywhere): '))
            elif choice in ('1', '2'):
                content = read_paste()
                if choice == '1':
                    summarize_json(content)
                else:
                    inspect_http(content)
            else:
                print('Choose 1, 2, 3 or 4.')
            print('')
        except (OSError, ValueError) as exc:
            print('Error:', exc)
        except (EOFError, KeyboardInterrupt):
            print('\nExiting.')
            return


if __name__ == '__main__':
    main()
