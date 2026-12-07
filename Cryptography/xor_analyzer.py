#!/usr/bin/env python3
"""Offline CTF XOR helper. Supports single-byte ranking or a supplied repeating key.

No external packages, networking, or automatic flag submission.
"""
import argparse
import base64
from pathlib import Path

FLAG_HINTS = (b"flag{", b"picoctf{", b"academy{", b"csc{", b"ctf{")
COMMON = (b" the ", b" and ", b" of ", b" to ", b" is ", b" that ", b" a ")


def read_input(args):
    if args.text is not None:
        return args.text.encode("utf-8")
    if args.hex is not None:
        return bytes.fromhex("".join(args.hex.split()))
    if args.base64 is not None:
        return base64.b64decode(args.base64, validate=True)
    p = Path(args.file)
    if p.stat().st_size > args.max_bytes:
        raise ValueError(f"file exceeds --max-bytes ({args.max_bytes}); select a smaller input")
    return p.read_bytes()


def xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def quality(data, hint):
    if not data:
        return -1e9
    printable = sum(1 for b in data if b in (9, 10, 13) or 32 <= b <= 126) / len(data)
    letters = sum(1 for b in data if 65 <= b <= 90 or 97 <= b <= 122) / len(data)
    spaces = data.count(32) / len(data)
    control = sum(1 for b in data if b < 32 and b not in (9, 10, 13)) / len(data)
    low = data.lower()
    phrase = sum(low.count(word) for word in COMMON)
    bonus = 50 if hint and hint.lower() in low else 0
    bonus += 25 if any(flag in low for flag in FLAG_HINTS) else 0
    return 20 * printable + 6 * letters + 4 * spaces - 25 * control + min(phrase, 5) * 4 + bonus


def preview(data, limit):
    s = data[:limit].decode("utf-8", "backslashreplace")
    return s.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + ("..." if len(data) > limit else "")


def analyze(args):
    """Do one analysis, with the same behaviour in CLI and interactive modes."""
    if not 1 <= args.top <= 50 or not 10 <= args.preview <= 5000 or args.max_bytes <= 0:
        raise ValueError("--top must be 1..50, --preview 10..5000, and --max-bytes positive")
    data = read_input(args)
    if not data:
        raise ValueError("input is empty")
    if args.save and args.key is None and args.key_hex is None:
        raise ValueError("--save requires a supplied key")
    if args.key is not None or args.key_hex is not None:
        k = args.key.encode("utf-8") if args.key is not None else bytes.fromhex(args.key_hex)
        if not k:
            raise ValueError("XOR key cannot be empty")
        result = xor(data, k)
        print(f"Supplied-key XOR ({len(k)}-byte key): {preview(result, args.preview)}")
        if args.save:
            Path(args.save).write_bytes(result)
            print(f"Saved {len(result)} bytes to {args.save}")
        return
    hint = args.contains.encode("utf-8")
    candidates = [(quality(xor(data, bytes([k])), hint), k) for k in range(256)]
    candidates.sort(reverse=True)
    print("Ranked SINGLE-BYTE XOR candidates; English scoring is heuristic, not proof.\n")
    for score, k in candidates[:args.top]:
        print(f"key=0x{k:02x} ({k:3}) score={score:5.1f}  {preview(xor(data, bytes([k])), args.preview)}")
    print("\nFor repeating-key XOR, supply a known key. This tool does not crack repeating keys automatically.")


def interactive():
    """Beginner-friendly terminal prompts when script is run without arguments."""
    print("\n=== SANReN XOR Analyzer | interactive mode ===")
    print("Paste ciphertext, analyse it, and repeat. Press Ctrl+C to exit.\n")
    while True:
        print("Input type:  1) Hex ciphertext  2) Base64  3) Plain text  4) Local file  5) Quit")
        try:
            choice = input("Choose [1-5]: ").strip().lower()
            if choice in ("5", "q", "quit", "exit"):
                print("Good luck in the CTF!")
                return
            kind = {"1": "hex", "2": "base64", "3": "text", "4": "file"}.get(choice)
            if kind is None:
                print("Please enter 1, 2, 3, 4, or 5.\n")
                continue
            payload = input(f"Paste {kind} input" + (" (path to local file)" if kind == "file" else "") + ": ")
            if not payload:
                print("Input is empty; try again.\n")
                continue
            method = input("Known XOR key? [Enter] automatically try all single-byte keys / [t] text key / [h] hex key: ").strip().lower()
            key = key_hex = None
            if method in ("t", "text"):
                key = input("Enter the known text key: ")
            elif method in ("h", "hex"):
                key_hex = input("Enter known key as hex, e.g. 1337: ").strip()
            elif method not in ("", "a", "auto"):
                print("Unknown key option; try again.\n")
                continue
            top = 10
            hint = ""
            save = None
            if key is None and key_hex is None:
                hint = input("Optional expected text, e.g. flag{ (Enter to skip): ").strip()
                raw_top = input("How many candidate keys to display? [10]: ").strip()
                if raw_top:
                    top = int(raw_top)
            else:
                save = input("Optional output file path for full decoded bytes (Enter to skip): ").strip() or None
            fields = {"file": None, "text": None, "hex": None, "base64": None}
            fields[kind] = payload
            args = argparse.Namespace(**fields, key=key, key_hex=key_hex, contains=hint,
                                      top=top, preview=130, max_bytes=5_000_000, save=save)
            print("\n--- Results ---")
            analyze(args)
            print("--- End results ---\n")
        except (ValueError, OSError, base64.binascii.Error) as exc:
            print(f"Input error: {exc}\n")
        except (EOFError, KeyboardInterrupt):
            print("\nExiting XOR analyzer.")
            return


def main():
    ap = argparse.ArgumentParser(description="Rank single-byte XOR candidates or decode with a known key. No arguments = interactive prompts.")
    inp = ap.add_mutually_exclusive_group()
    inp.add_argument("--file", help="local input file (raw bytes)")
    inp.add_argument("--text", help="input text as UTF-8")
    inp.add_argument("--hex", help="hex input (spaces allowed)")
    inp.add_argument("--base64", help="Base64-encoded input")
    key = ap.add_mutually_exclusive_group()
    key.add_argument("--key", help="known repeating text key (UTF-8)")
    key.add_argument("--key-hex", help="known repeating hex key")
    ap.add_argument("--contains", default="", help="expected substring, helps rank candidates")
    ap.add_argument("--top", type=int, default=10, help="candidate count (1..50)")
    ap.add_argument("--preview", type=int, default=130, help="maximum preview characters")
    ap.add_argument("--max-bytes", type=int, default=5_000_000, help="maximum file size in bytes")
    ap.add_argument("--save", help="write full decoded bytes (requires a known key)")
    args = ap.parse_args()
    if not any(getattr(args, kind) is not None for kind in ("file", "text", "hex", "base64")):
        if any(x is not None for x in (args.key, args.key_hex, args.save)) or args.contains or args.top != 10:
            ap.error("supply --text/--hex/--base64/--file, or run without arguments for interactive mode")
        interactive()
    else:
        try:
            analyze(args)
        except (ValueError, OSError, base64.binascii.Error) as exc:
            ap.error(str(exc))


if __name__ == "__main__":
    main()
