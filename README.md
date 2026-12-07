# SANReN 2026 Universal Interactive CTF Toolkit

**16 topic folders | 45 Python helpers | per-folder installation instructions**

This repository consolidates selected helpers from your earlier V3, Crypto Quick Kit and Stego/API toolkit, then adds offline-first and scope-checked tools. It does not replace every original V3 note, lab or Attack & Defence file; keep your original V3 archive separately. Every category has a `README.md`, `apt-packages.txt`, `requirements.txt` and `install.sh`.

## Fast start on Kali Linux

```bash
sudo apt update && sudo apt install -y unzip python3 git
unzip SANReN_2026_Universal_Interactive_Toolkit.zip
cd SANReN_2026_Universal_Interactive_Toolkit
bash setup_kali.sh --core
python3 check_setup.py
python3 run.py
```

**`run.py` is the easy two-step menu**: pick a category, then a script. `[PROMPTS]` means it asks for text, a full filename/path, or other inputs. `[CLI]` means it needs command-line switches; the launcher shows its `--help` instead. For a file under another folder use an absolute path like `/home/kali/Downloads/audio.wav` or `~/Downloads/audio.wav` (some scripts expand `~`). No Python tool here automatically knows which challenge you mean.

For additional optional tools (may require a larger download):

```bash
bash setup_kali.sh --extended
```

Or install **only one category's requirements**:

```bash
cd 02_Steganography
bash install.sh
```

Review each `install.sh` and your event's rules before executing it. Kali's apt package availability can vary. `requirements.txt` is only for optional Python dependencies; `apt-packages.txt` lists system packages. On Kali, apt-installed `python3-pil` and `python3-numpy` avoid conflicts with the system-managed Python environment. The helpers use Python standard library unless their folder explicitly states otherwise.

## Folder index

- **`01_Cryptography/`**: Cryptography. 6 Python helpers.
- **`02_Steganography/`**: Steganography. 6 Python helpers.
- **`03_API_Security/`**: API Security. 2 Python helpers.
- **`04_Web_Exploitation/`**: Web Exploitation. 3 Python helpers.
- **`05_Binary_Exploitation/`**: Binary Exploitation. 3 Python helpers.
- **`06_Reverse_Engineering/`**: Reverse Engineering. 2 Python helpers.
- **`07_Mobile_Security/`**: Mobile Security. 3 Python helpers.
- **`08_OSINT/`**: OSINT. 4 Python helpers.
- **`09_Vulnerability_Assessment/`**: Vulnerability Assessment. 3 Python helpers.
- **`10_Digital_Forensics/`**: Digital Forensics. 4 Python helpers.
- **`11_Networking/`**: Networking. 4 Python helpers.
- **`12_Password_Cracking/`**: Password Cracking. 2 Python helpers.
- **`13_Social_Engineering/`**: Social Engineering. 2 Python helpers.
- **`14_Lockpicking/`**: Lockpicking. 0 Python helpers.
- **`15_MATLAB_ML/`**: MATLAB / Machine Learning. 1 Python helpers.
- **`16_Attack_Defence/`**: Attack & Defence (deferred). 0 Python helpers.

## What this DOES NOT do

- It is a **curated, practical** toolkit, not literally every possible CTF technique, exploit or stego codec. No program can automatically solve every challenge.
- Existing analysis helpers can find leads, **not certify vulnerabilities or guess unknown flags**.
- No automated phishing, impersonation, arbitrary-target exploitation, mass scans, credential stuffing, live packet interception or flag submission.
- The `16_Attack_Defence/` folder is **deliberately deferred until Wednesday night**, per your earlier plan. Earlier A&D training material is not bundled as live automation.
- Lockpicking requires authorised physical practice and has a written guide, not scripts.
- MATLAB/ML category is a lightweight CSV triage aid; sponsored-challenge details remain unconfirmed.

## Private GitHub repository and access from another laptop

Open `GITHUB_PRIVATE_SETUP.md` for step-by-step `git`/GitHub CLI instructions and read-only SSH deploy keys. **Do not make the repo public to access it from another laptop.** GitHub is not connected in this chat, so no upload or visibility change has been made.

## Data safety

Use only local files you own or organiser-authorised challenge assets/targets. Never put real access tokens, passwords, personal data, flags or competition challenge data into GitHub. `.gitignore` blocks common secret and analysis-output paths, but manually inspect `git status`/`git diff --cached` before uploading: a `.gitignore` cannot guarantee secrets won't leak.

## Testing

```bash
python3 -m compileall -q .
python3 tests/smoke_test.py
python3 check_setup.py
```

Results in `TEST_REPORT.md`; tests are synthetic/offline where possible. Some optional third-party tools cannot be tested on this build machine. Local Kali verification is still necessary.
