#!/usr/bin/env python3
"""Offline, bounded exploratory decoding of common CTF text encodings.

Every candidate is a guess. Verify source/encoding before treating output as meaningful.
"""
import argparse
import base64
import binascii
import codecs
import re
from collections import deque
from pathlib import Path
from urllib.parse import unquote_to_bytes

MAX_INPUT = 200_000


def safe_preview(data, limit=150):
    return data[:limit].decode("utf-8", "backslashreplace").replace("\n", "\\n").replace("\r", "\\r") + ("..." if len(data) > limit else "")


def plausible(data):
    if not data:
        return False
    return sum(32 <= b < 127 or b in (9, 10, 13) for b in data) / len(data) >= .68


def decodings(data):
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return
    compact = "".join(text.split())
    if compact and len(compact) % 2 == 0 and re.fullmatch(r"[\da-fA-F]+", compact):
        try:
            yield "hex", bytes.fromhex(compact)
        except ValueError:
            pass
    for name, decoder, rule in (
        ("base64", lambda t: base64.b64decode(t, validate=True), r"[A-Za-z0-9+/]*={0,2}"),
        ("base64url", lambda t: base64.b64decode(t.replace("-", "+").replace("_", "/"), validate=True), r"[A-Za-z0-9_-]*={0,2}"),
        ("base32", lambda t: base64.b32decode(t, casefold=True), r"[A-Za-z2-7]*={0,6}"),
    ):
        if len(compact) >= 4 and len(compact) % (8 if name == "base32" else 4) == 0 and re.fullmatch(rule, compact):
            try:
                out = decoder(compact)
                if out and out != data:
                    yield name, out
            except (ValueError, binascii.Error):
                pass
    if "%" in text:
        decoded = unquote_to_bytes(text)
        if decoded != data:
            yield "percent/url", decoded
    if re.fullmatch(r"(?:[01]{8}(?:\s+|$))+", text):
        try:
            yield "binary 8-bit", bytes(int(s, 2) for s in text.split())
        except ValueError:
            pass
    if re.fullmatch(r"(?:\d{1,3}(?:[\s,]+|$))+", text):
        try:
            values = [int(s) for s in re.split(r"[\s,]+", text.strip(" ,\r\n"))]
            if len(values) >= 2 and all(0 <= x <= 255 for x in values):
                yield "decimal byte list", bytes(values)
        except ValueError:
            pass
    if "\\x" in text and re.fullmatch(r"(?:\\x[0-9a-fA-F]{2})+", text):
        yield "\\xNN escaped hex", bytes.fromhex(text.replace("\\x", ""))
    if any(c.isalpha() for c in text):
        rotated = codecs.decode(text, "rot_13").encode("utf-8")
        if rotated != data:
            yield "ROT13 candidate", rotated


def analyze(original, depth=2, max_results=25, show_binary=False):
    if not original:
        raise ValueError("input is empty")
    if len(original) > MAX_INPUT:
        raise ValueError(f"input limit is {MAX_INPUT} bytes")
    if not 0 <= depth <= 3 or not 1 <= max_results <= 100:
        raise ValueError("depth must be 0..3 and max-results must be 1..100")
    print(f"Input: {len(original)} bytes | preview: {safe_preview(original)}")
    seen = {original}
    q = deque([(original, [], 0)])
    count = 0
    while q and count < max_results:
        data, trail, level = q.popleft()
        if level >= depth:
            continue
        for name, result in decodings(data):
            if not result or result == data or result in seen or len(result) > MAX_INPUT:
                continue
            seen.add(result)
            chain = trail + [name]
            if plausible(result) or show_binary:
                count += 1
                print(f"[{count:02}] {' -> '.join(chain)}: {safe_preview(result)}")
                if count >= max_results:
                    break
            if name != "ROT13 candidate":
                q.append((result, chain, level + 1))
    if not count:
        print("No clearly printable candidates found. Could be encrypted, compressed, binary, or an unsupported encoding.")
    print("Reminder: output is exploratory. Base64/hex are encodings, not encryption.")


def interactive():
    print("\n=== SANReN Encoding Triage | interactive mode ===")
    print("Paste encoded text to find possible decoding layers. Press Ctrl+C to exit.\n")
    while True:
        print("Input type:  1) Paste encoded text  2) Local text file  3) Quit")
        try:
            choice = input("Choose [1-3]: ").strip().lower()
            if choice in ("3", "q", "quit", "exit"):
                print("Good luck in the CTF!")
                return
            if choice == "1":
                content = input("Paste the encoded text: ")
                original = content.encode("utf-8")
            elif choice == "2":
                path = Path(input("Path to encoded text file: ").strip()).expanduser()
                if path.stat().st_size > MAX_INPUT:
                    raise ValueError(f"input limit is {MAX_INPUT} bytes")
                original = path.read_bytes()
            else:
                print("Please enter 1, 2, or 3.\n")
                continue
            raw_depth = input("Number of decoding layers to try [2] (0-3): ").strip()
            depth = int(raw_depth) if raw_depth else 2
            binary = input("Show binary/non-printable candidates too? [y/N]: ").strip().lower() in ("y", "yes")
            print("\n--- Results ---")
            analyze(original, depth=depth, show_binary=binary)
            print("--- End results ---\n")
        except (OSError, ValueError) as exc:
            print(f"Input error: {exc}\n")
        except (EOFError, KeyboardInterrupt):
            print("\nExiting encoding triage.")
            return


def main():
    p = argparse.ArgumentParser(description="Explore encoding layers. No arguments = interactive prompts.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--text", help="encoded text to analyse")
    src.add_argument("--file", help="local file containing encoded text")
    p.add_argument("--depth", type=int, default=2, help="maximum nested decode depth (0..3)")
    p.add_argument("--max-results", type=int, default=25, help="max candidates to show (1..100)")
    p.add_argument("--show-binary", action="store_true", help="include less printable candidates")
    args = p.parse_args()
    if args.text is None and args.file is None:
        if args.depth != 2 or args.max_results != 25 or args.show_binary:
            p.error("supply --text/--file, or run without arguments for interactive mode")
        interactive()
    else:
        try:
            if args.text is not None:
                original = args.text.encode("utf-8")
            else:
                f = Path(args.file).expanduser()
                if f.stat().st_size > MAX_INPUT:
                    raise ValueError(f"input limit is {MAX_INPUT} bytes")
                original = f.read_bytes()
            analyze(original, args.depth, args.max_results, args.show_binary)
        except (OSError, ValueError) as exc:
            p.error(str(exc))


if __name__ == "__main__":
    main()
