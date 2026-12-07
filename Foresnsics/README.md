# Digital Forensics

Work from copies of evidence. Record hashes, inspect archives without extracting them, and build a timestamp overview.

## Scripts

### `archive_inventory.py`

Inspect ZIP or TAR members and suspicious paths without extracting anything.

Run: `python3 archive_inventory.py`. The script asks for a file path or text when needed.

### `file_timeline.py`

Sort local file modification times for quick forensic context (not a full timeline).

Run: `python3 file_timeline.py`. The script asks for a file path or text when needed.

### `forensics_scan.py`

Read-only initial triage of a local CTF challenge file.

Run: `python3 forensics_scan.py`. The script asks for a file path or text when needed.

### `hash_manifest.py`

Create a SHA-256 evidence inventory from files in a local directory, no uploads.

Run: `python3 hash_manifest.py`. The script asks for a file path or text when needed.

## Kali requirements

This folder has its own `apt-packages.txt`, `requirements.txt`, and `install.sh`.

To install required system packages on Kali (review before running):

```bash
cd 10_Digital_Forensics
bash install.sh
```

These scripts were tested on example inputs. Tool versions, codecs and challenge formats vary. Optional executables may not be installed.

## Security boundary

Operate only on your own local challenge files or explicitly approved competition targets. Outputs are hints, not guaranteed findings or flags.
