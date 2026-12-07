# Networking

pcap_quick.py reads an existing PCAP using tshark, without live sniffing. local_baseline.py examines only your own system.

## Scripts

### `local_baseline.py`

Read-only snapshot of YOUR Kali host and an optional authorised TCP port.

Run: `python3 local_baseline.py`. Runs with safe local defaults.

### `pcap_filter_helper.py`

Build suggested read-only tshark/Wireshark filters without launching live capture.

Run: `python3 pcap_filter_helper.py`. The script asks for a file path or text when needed.

### `pcap_quick.py`

Interactive front end to the bundled offline tshark PCAP summary.

Run: `python3 pcap_quick.py`. The script asks for a file path or text when needed.

### `pcap_summary.py`

Read-only PCAP summary using local tshark. No live capture, payload export or network I/O.

Command-line helper: `python3 pcap_summary.py --help` for usage. Use the interactive counterpart in this folder when offered.

## Kali requirements

This folder has its own `apt-packages.txt`, `requirements.txt`, and `install.sh`.

To install required system packages on Kali (review before running):

```bash
cd 11_Networking
bash install.sh
```

These scripts were tested on example inputs. Tool versions, codecs and challenge formats vary. Optional executables may not be installed.

## Security boundary

Operate only on your own local challenge files or explicitly approved competition targets. Outputs are hints, not guaranteed findings or flags.
