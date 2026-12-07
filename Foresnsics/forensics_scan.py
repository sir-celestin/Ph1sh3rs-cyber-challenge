#!/usr/bin/env python3
"""Read-only initial triage of a local CTF challenge file."""
import hashlib
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def run(*args):
    if not shutil.which(args[0]):
        return f"{args[0]} is not installed.\n"
    try:
        result = subprocess.run(args, capture_output=True, text=True,
                                errors="replace", timeout=60)
        return result.stdout + result.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"Command failed: {exc}\n"


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else input("Enter filename: ").strip()
    target = Path(name).expanduser().resolve()
    if not target.is_file():
        print("File not found:", target)
        return 1

    path = str(target)
    with target.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    raw_strings = run("strings", path)
    matches = "\n".join(line for line in raw_strings.splitlines()
                        if re.search(r"academy|picoctf|CSC|flag|secret|password", line, re.I))
    if not shutil.which("strings") or raw_strings.startswith("Command failed:"):
        matches = raw_strings
    sections = [
        ("FILE INFORMATION", run("file", path) + f"Size: {target.stat().st_size} bytes\n"),
        ("SHA256 HASH", digest),
        ("FILE HEADER", run("xxd", "-l", "64", path)),
        ("INTERESTING STRINGS", matches or "No matching printable strings found."),
        ("METADATA", run("exiftool", path)),
        ("EMBEDDED FILES", run("binwalk", path)),
    ]
    report = "\n\n".join(f"===== {title} =====\n{body.rstrip()}" for title, body in sections)
    folder = Path("forensics_logs")
    folder.mkdir(exist_ok=True)
    output = folder / f"report_{datetime.now():%Y%m%d_%H%M%S_%f}.txt"
    output.write_text(report + "\n", encoding="utf-8")
    print(report)
    print(f"\nReport saved to: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
