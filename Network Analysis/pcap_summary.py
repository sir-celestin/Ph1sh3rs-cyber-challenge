#!/usr/bin/env python3
"""Read-only PCAP summary using local tshark. No live capture, payload export or network I/O."""
import argparse
from collections import Counter
from pathlib import Path
import shutil
import subprocess


def main():
    p = argparse.ArgumentParser(description="Offline protocol and flow summary of a local PCAP/PCAPNG using tshark.")
    p.add_argument("file", help="local captured packet file")
    p.add_argument("--max-frames", type=int, default=100_000, help="limit packets analysed (1..500000)")
    p.add_argument("--top", type=int, default=12, help="rows per summary (1..50)")
    args = p.parse_args()
    if not 1 <= args.max_frames <= 500000 or not 1 <= args.top <= 50:
        p.error("max-frames must be 1..500000 and top must be 1..50")
    path = Path(args.file)
    if not path.is_file():
        p.error("file not found")
    if not shutil.which("tshark"):
        p.error("tshark not installed; try: sudo apt install tshark")
    cmd = ["tshark", "-r", str(path), "-c", str(args.max_frames), "-T", "fields",
           "-e", "_ws.col.Protocol", "-e", "ip.src", "-e", "ip.dst", "-e", "ipv6.src", "-e", "ipv6.dst", "-E", "separator=/t"]
    protocols, hosts, peers = Counter(), Counter(), Counter()
    n = 0
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
        assert proc.stdout
        for line in proc.stdout:
            proto, ip1, ip2, v61, v62 = (line.rstrip("\n").split("\t") + [""] * 5)[:5]
            src, dst = ip1 or v61, ip2 or v62
            n += 1
            protocols[proto or "unknown"] += 1
            if src:
                hosts[src] += 1
            if dst:
                hosts[dst] += 1
            if src and dst:
                peers[(src, dst)] += 1
        error = (proc.stderr.read() if proc.stderr else "")[:1500]
        status = proc.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        p.error(f"tshark could not process file: {type(exc).__name__}")
    if status != 0:
        p.error("tshark failed: " + error)
    print(f"File: {path.name}\nFrames inspected: {n} (limit {args.max_frames})")
    for title, counter in (("Protocols", protocols), ("IP endpoints", hosts), ("Directed IP pairs", peers)):
        print("\n" + title)
        for label, count in counter.most_common(args.top):
            if isinstance(label, tuple):
                label = " -> ".join(label)
            print(f"  {count:>7}  {label}")
    print("\nSummary only. Inspect individual streams in Wireshark, within the authorised challenge scope.")


if __name__ == "__main__":
    main()
