# Cryptography

Try encoding triage, then XOR analysis, then hash identification. RSA helper is for challenge-supplied weak parameters, NOT modern RSA breaking.

## Scripts

### `encoding_triage.py`

Offline, bounded exploratory decoding of common CTF text encodings.

Run: `python3 encoding_triage.py`. The script asks for a file path or text when needed.

### `hash_analyzer.py`

Offline, interactive hash identifier and *candidate* matcher for authorised CTF labs.

Run: `python3 hash_analyzer.py`. The script asks for a file path or text when needed.

### `leaked_phi.py`

Recover textbook RSA primes from a disclosed Euler totient phi(n).

Command-line helper: `python3 leaked_phi.py --help` for usage. Use the interactive counterpart in this folder when offered.

### `rsa_hex_helper.py`

CTF crypto utilities: safely decode hex text and calculate textbook RSA numbers.

Command-line helper: `python3 rsa_hex_helper.py --help` for usage. Use the interactive counterpart in this folder when offered.

### `rsa_workbench.py`

Interactive educational textbook RSA and known phi helper; no dependency beyond Python.

Run: `python3 rsa_workbench.py`. The script asks for a file path or text when needed.

### `xor_analyzer.py`

Offline CTF XOR helper. Supports single-byte ranking or a supplied repeating key.

Run: `python3 xor_analyzer.py`. The script asks for a file path or text when needed.

## Kali requirements

This folder has its own `apt-packages.txt`, `requirements.txt`, and `install.sh`.

To install required system packages on Kali (review before running):

```bash
cd 01_Cryptography
bash install.sh
```

These scripts were tested on example inputs. Tool versions, codecs and challenge formats vary. Optional executables may not be installed.

## Security boundary

Operate only on your own local challenge files or explicitly approved competition targets. Outputs are hints, not guaranteed findings or flags.
