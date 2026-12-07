#!/usr/bin/env python3
"""Compare one fixed HTTP GET endpoint with no token, token A and token B.

Designed for owned localhost labs or explicit competition-authorized endpoints only.
No crawling, guessing IDs, bulk automation, token logging or flag submission.
"""
import argparse
import hashlib
import ipaddress
import json
import getpass
import os
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # redirects are reported, never followed to an unintended host


def is_loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def get_one(opener, url, token, timeout, limit):
    headers = {"User-Agent": "SANReN-Lab-Auth-Matrix/1.0", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        response = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        data = response.read(limit + 1)
        truncated = len(data) > limit
        if truncated:
            data = data[:limit]
        result = {"status": response.status, "bytes_read": len(data), "truncated": truncated,
                  "sha256_prefix": hashlib.sha256(data).hexdigest()[:16]}
        if response.headers.get("Location"):
            result["redirect_location"] = "[location withheld; redirects are not followed]"
        try:
            obj = json.loads(data)
            if isinstance(obj, dict):
                result["json_keys"] = sorted(str(k) for k in obj.keys())[:20]
                for k in ("id", "owner_id", "is_admin", "role"):
                    if k in obj and type(obj[k]) in (bool, int, str) and len(str(obj[k])) < 60:
                        result[k] = obj[k]
        except (ValueError, UnicodeDecodeError):
            pass
        return result


def main():
    p = argparse.ArgumentParser(description="Perform at most three GET requests to ONE explicitly authorized API URL.")
    p.add_argument("--url", help="exact full endpoint URL; omit for interactive prompts")
    p.add_argument("--token-a-env", default="API_TOKEN_A", help="environment variable containing token A")
    p.add_argument("--token-b-env", default="API_TOKEN_B", help="environment variable containing token B")
    p.add_argument("--no-anonymous", action="store_true", help="skip unauthenticated baseline")
    p.add_argument("--authorized-remote", action="store_true", help="confirm explicit permission for a non-loopback endpoint")
    p.add_argument("--timeout", type=float, default=5, help="timeout per request (1..30s)")
    p.add_argument("--max-response", type=int, default=32768, help="maximum bytes per response (1..262144)")
    args = p.parse_args()
    if args.url is None:
        interactive()
        return
    token_a, token_b = os.getenv(args.token_a_env), os.getenv(args.token_b_env)
    run_checks(args.url, token_a, token_b, not args.no_anonymous,
               args.authorized_remote, args.timeout, args.max_response, p.error)


def run_checks(url, token_a, token_b, include_anonymous, authorized_remote, timeout, limit, fail):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        fail("provide an http(s) URL without embedded credentials")
    if parsed.fragment:
        fail("URL fragments are not supported")
    if not is_loopback(parsed.hostname) and not authorized_remote:
        fail("non-local target blocked: use --authorized-remote ONLY with explicit scope permission")
    if not 1 <= timeout <= 30 or not 1 <= limit <= 262144:
        fail("timeout must be 1..30 and max-response must be 1..262144")
    if not token_a and not token_b and not include_anonymous:
        fail("no requests selected; provide a token or enable anonymous baseline")
    print("Target:", url)
    print("Only 1 fixed URL; GET only; no redirects; bearer tokens never printed.")
    print("Use only where both identities and this endpoint are within challenge scope.\n")
    runs = []
    if include_anonymous:
        runs.append(("anonymous", None))
    if token_a:
        runs.append(("user_A", token_a))
    if token_b:
        runs.append(("user_B", token_b))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    for label, token in runs:
        try:
            result = get_one(opener, url, token, timeout, limit)
            print(label + ": " + json.dumps(result, ensure_ascii=True, sort_keys=True))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            print(label + ": request failed: " + type(exc).__name__)
    print("\nInterpretation: identical 200 responses can warrant investigation, but status alone does NOT prove BOLA/BFLA.")
    print("Confirm expected resource owner/role, known-good access, and challenge scope before any conclusion.")


def interactive():
    print("\n=== SANReN API Authorization Comparator ===")
    print("Only one exact challenge-authorized URL, up to three GET requests, no redirects.")
    print("Tokens are read without echo. They are not saved or printed.")
    while True:
        try:
            url = input("Exact GET endpoint URL (Enter to quit): ").strip()
            if not url:
                return
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                print('Enter a full http:// or https:// URL.\n')
                continue
            remote = not is_loopback(parsed.hostname)
            if input('Is this URL and each test identity EXPLICITLY authorized? Type YES: ').strip() != 'YES':
                print('No requests sent.\n')
                continue
            if remote and input('Non-local endpoint: confirm organiser scope by typing REMOTE: ').strip() != 'REMOTE':
                print('Remote request blocked.\n')
                continue
            anonymous = input('Include anonymous GET? [Y/n]: ').strip().lower() not in ('n', 'no')
            a = getpass.getpass('Token for user A (Enter to skip): ').strip()
            b = getpass.getpass('Token for user B (Enter to skip): ').strip()
            if not (anonymous or a or b):
                print('No requests selected.\n')
                continue
            print('\n--- Comparing GET responses ---')
            run_checks(url, a or None, b or None, anonymous, remote, 5, 32768,
                       lambda msg: (_ for _ in ()).throw(ValueError(msg)))
            print('--- Comparison complete ---\n')
        except (ValueError, OSError) as exc:
            print('Input error:', exc)
        except (EOFError, KeyboardInterrupt):
            print('\nExiting.')
            return


if __name__ == "__main__":
    main()
