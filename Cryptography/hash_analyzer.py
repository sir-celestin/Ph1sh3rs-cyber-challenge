#!/usr/bin/env python3
"""Offline, interactive hash identifier and *candidate* matcher for authorised CTF labs.

No network requests, online lookup, or unsalted hash reversal. Uses only Python stdlib.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import re
from pathlib import Path

ALGORITHMS = (
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
    "sha3_224", "sha3_256", "sha3_384", "sha3_512", "blake2s", "blake2b",
)
AVAILABLE = {name: hashlib.new(name).digest_size * 2 for name in ALGORITHMS
             if name in hashlib.algorithms_available}
MAX_CANDIDATES = 1_000_000


def normalise_digest(digest: str) -> str:
    value = digest.strip().lower()
    if value.startswith("0x"):
        value = value[2:]
    if not value or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError("Expected a hexadecimal digest (only 0-9 and a-f).")
    if len(value) % 2:
        raise ValueError("Hex digest must have an even number of characters.")
    return value


def recognise(raw: str) -> list[str]:
    token = raw.strip()
    if token.startswith(("$2a$", "$2b$", "$2y$")):
        print("Possible bcrypt (adaptive password hash). Not handled by this helper.")
        print("Use an authorised password-auditing workflow, e.g. John/Hashcat where permitted.")
        return []
    if token.startswith("$argon2"):
        print("Possible Argon2 password hash. Not handled by this helper.")
        return []
    if token.startswith(("$pbkdf2", "pbkdf2_", "scrypt:")):
        print("Possible password KDF. This helper does not process structured KDF hashes.")
        return []
    try:
        digest = normalise_digest(token)
    except ValueError as exc:
        print(f"Unsupported hash format: {exc}")
        return []
    matches = [name for name, size in AVAILABLE.items() if len(digest) == size]
    print(f"Hexadecimal digest: {len(digest)} characters ({len(digest) * 4} bits)")
    if matches:
        print("Possible algorithms by length: " + ", ".join(matches))
        print("Length alone DOES NOT prove which algorithm produced a digest.")
    else:
        print("No standard-length match in this tool. It may be truncated or use another format.")
    return matches


def choose_algorithms(raw: str, forced: str = "auto") -> tuple[str, list[str]]:
    digest = normalise_digest(raw)
    if forced == "auto":
        candidates = [name for name, size in AVAILABLE.items() if size == len(digest)]
        if not candidates:
            raise ValueError("No known algorithm matches that digest length. Supply a supported digest.")
    else:
        if forced not in AVAILABLE:
            raise ValueError("Unsupported algorithm; choose one of: " + ", ".join(AVAILABLE))
        if AVAILABLE[forced] != len(digest):
            raise ValueError(f"{forced} expects {AVAILABLE[forced]} hex characters, got {len(digest)}")
        candidates = [forced]
    return digest, candidates


def salt_bytes(salt: str | None, salt_hex: str | None) -> bytes:
    if salt_hex is not None:
        if len(salt_hex) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", salt_hex):
            raise ValueError("Salt hexadecimal text must contain pairs of hex digits")
        return bytes.fromhex(salt_hex)
    return salt.encode("utf-8") if salt is not None else b""


def hash_candidate(word: bytes, algorithm: str, salt: bytes, position: str) -> str:
    if position == "prefix":
        value = salt + word
    elif position == "suffix":
        value = word + salt
    elif position == "none":
        value = word
    else:
        raise ValueError("salt position must be none, prefix or suffix")
    return hashlib.new(algorithm, value).hexdigest()


def check_candidates(raw: str, words, algorithm: str = "auto", salt: bytes = b"",
                     position: str = "none", limit: int = MAX_CANDIDATES) -> bool:
    digest, methods = choose_algorithms(raw, algorithm)
    if not 1 <= limit <= MAX_CANDIDATES:
        raise ValueError(f"Maximum candidates must be between 1 and {MAX_CANDIDATES:,}")
    if salt and position == "none":
        raise ValueError("Set salt position to 'prefix' or 'suffix' to use the supplied salt")
    print("Checking candidate plaintexts locally using: " + ", ".join(methods))
    print(f"Salt mode: {position}; length: {len(salt)} byte(s)")
    checked = 0
    for word in words:
        if checked >= limit:
            print(f"Stopped at the safety limit of {limit:,} candidates")
            break
        if isinstance(word, str):
            word = word.encode("utf-8")
        checked += 1
        for method in methods:
            candidate_digest = hash_candidate(word, method, salt, position)
            if hmac.compare_digest(candidate_digest, digest):
                print(f"[MATCH] {method} | candidate: {word.decode('utf-8', errors='backslashreplace')!r}")
                print(f"Candidates checked: {checked:,}")
                return True
    print(f"No match among {checked:,} candidate(s). This does not establish that the hash is uncrackable.")
    return False


def wordlist_lines(filename: Path):
    # Stream one candidate at a time; never load the full wordlist into memory.
    with filename.expanduser().open("rb") as handle:
        for line in handle:
            word = line.rstrip(b"\r\n")
            if len(word) > 4096:
                continue
            yield word


def read_salt_interactive():
    raw = input("Salt provided by the challenge? Enter to skip, [t] text, [h] hex: ").strip().lower()
    if not raw:
        return b"", "none"
    if raw not in ("t", "h"):
        raise ValueError("Please choose t, h or Enter")
    value = input("Paste salt: ")
    salt = salt_bytes(value if raw == "t" else None, value if raw == "h" else None)
    pos = input("Is hash based on salt+password [p] or password+salt [s]? [s]: ").strip().lower()
    if pos not in ("", "p", "s"):
        raise ValueError("Please choose p or s")
    return salt, ("prefix" if pos == "p" else "suffix")


def interactive():
    print("\n=== SANReN Hash Analyzer | OFFLINE interactive mode ===")
    print("Hashes are one-way; this tool identifies candidates and tests known guesses.\n")
    while True:
        print("1) Identify possible hash format")
        print("2) Check one plaintext candidate")
        print("3) Test a local wordlist")
        print("4) Generate a hash from text")
        print("5) Quit")
        try:
            choice = input("Choose [1-5]: ").strip()
            if choice == "5":
                return
            if choice == "4":
                word = input("Text to hash: ").encode("utf-8")
                name = input("Algorithm [sha256]: ").strip().lower() or "sha256"
                if name not in AVAILABLE:
                    raise ValueError("Unknown algorithm. Available: " + ", ".join(AVAILABLE))
                print(f"{name}: {hashlib.new(name, word).hexdigest()}\n")
                continue
            if choice not in ("1", "2", "3"):
                print("Choose 1, 2, 3, 4 or 5.\n")
                continue
            raw = input("Paste the hash: ").strip()
            likely = recognise(raw)
            if choice == "1" or not likely:
                print()
                continue
            name = input("Algorithm [auto: try all matching lengths]: ").strip().lower() or "auto"
            salt, position = read_salt_interactive()
            if choice == "2":
                word = input("Candidate plaintext: ")
                check_candidates(raw, [word], name, salt, position, limit=1)
            else:
                path = Path(input("Path to local wordlist: ").strip()).expanduser()
                if not path.is_file():
                    raise ValueError(f"Wordlist does not exist: {path}")
                cap = input(f"Maximum candidates [{MAX_CANDIDATES:,}]: ").strip().replace(",", "")
                count = int(cap) if cap else MAX_CANDIDATES
                check_candidates(raw, wordlist_lines(path), name, salt, position, limit=count)
            print()
        except (ValueError, OSError) as exc:
            print(f"Input error: {exc}\n")
        except (KeyboardInterrupt, EOFError):
            print("\nExiting hash analyzer.")
            return


def main():
    parser = argparse.ArgumentParser(description="Offline hash analysis. Run without flags for interactive mode.")
    parser.add_argument("--identify", metavar="DIGEST", help="show possible hash formats")
    parser.add_argument("--hash", dest="digest", help="hex digest to test")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--candidate", help="one known candidate plaintext")
    source.add_argument("--wordlist", help="local wordlist path")
    parser.add_argument("--algorithm", default="auto", help="sha256, sha3_256, etc. (default auto)")
    salt = parser.add_mutually_exclusive_group()
    salt.add_argument("--salt", help="optional UTF-8 salt supplied by challenge")
    salt.add_argument("--salt-hex", help="optional hexadecimal salt")
    parser.add_argument("--salt-position", choices=("none", "prefix", "suffix"), default="none")
    parser.add_argument("--max-candidates", type=int, default=MAX_CANDIDATES)
    args = parser.parse_args()
    if not any((args.identify, args.digest, args.candidate is not None, args.wordlist)):
        interactive()
        return
    try:
        if args.identify:
            if args.digest or args.candidate is not None or args.wordlist:
                parser.error("--identify cannot be combined with --hash/--candidate/--wordlist")
            recognise(args.identify)
            return
        if args.digest is None or (args.candidate is None and args.wordlist is None):
            parser.error("To test a hash, use --hash with --candidate or --wordlist")
        if (args.salt is not None or args.salt_hex is not None) and args.salt_position == "none":
            parser.error("Choose --salt-position prefix or suffix when supplying salt")
        sb = salt_bytes(args.salt, args.salt_hex)
        if args.wordlist:
            check_candidates(args.digest, wordlist_lines(Path(args.wordlist)), args.algorithm,
                             sb, args.salt_position, args.max_candidates)
        else:
            check_candidates(args.digest, [args.candidate], args.algorithm, sb, args.salt_position, 1)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
