# Complete Script Catalog

Use `python3 run.py` and pick a category and `[PROMPTS]` helper. Command-line-only tools display `--help` in the launcher.

## Cryptography

Try encoding triage, then XOR analysis, then hash identification. RSA helper is for challenge-supplied weak parameters, NOT modern RSA breaking.

- **`encoding_triage.py`**: Offline, bounded exploratory decoding of common CTF text encodings. (Interactive)
- **`hash_analyzer.py`**: Offline, interactive hash identifier and *candidate* matcher for authorised CTF labs. (Interactive)
- **`leaked_phi.py`**: Recover textbook RSA primes from a disclosed Euler totient phi(n). (CLI / local default)
- **`rsa_hex_helper.py`**: CTF crypto utilities: safely decode hex text and calculate textbook RSA numbers. (CLI / local default)
- **`rsa_workbench.py`**: Interactive educational textbook RSA and known phi helper; no dependency beyond Python. (Interactive)
- **`xor_analyzer.py`**: Offline CTF XOR helper. Supports single-byte ranking or a supplied repeating key. (Interactive)

## Steganography

For images: stego_triage.py, then image_channels.py or msb_extract.py. For sound: wav_triage.py, audio_workbench.py. BMP repair always creates a COPY.

- **`audio_workbench.py`**: Ask for an audio file and optionally create a spectrogram PNG or WAV via ffmpeg. (Interactive)
- **`bmp_check_repair.py`**: SANReN CTF helper: inspect and optionally repair a simple 24-bit BMP. (Interactive)
- **`image_channels.py`**: Export individual RGB channels and basic least-significant-bit visualizations from a local image. (Interactive)
- **`msb_extract.py`**: Extract true pixel bit planes from local RGB CTF images (PNG/BMP recommended). (Interactive)
- **`stego_triage.py`**: Read-only local stego/file triage. No extraction, execution or network calls. (Interactive)
- **`wav_triage.py`**: Read-only WAV/RIFF inspection: channels, duration, unusual chunks and trailing bytes. (Interactive)

## API Security

For pasted responses: api_response_inspector.py. For a single authorized endpoint: api_auth_matrix.py. Never use production credentials or scan arbitrary IDs.

- **`api_auth_matrix.py`**: Compare one fixed HTTP GET endpoint with no token, token A and token B. (Interactive)
- **`api_response_inspector.py`**: Offline inspection of pasted API JSON, raw HTTP responses and JWTs. (Interactive)

## Web Exploitation

Paste a raw request/response, inspect local HTML, decode URL/JWT structure. These identify clues, not prove exploitable bugs.

- **`html_form_triage.py`**: Local-only static HTML form and resource inventory. (Interactive)
- **`http_artifact_triage.py`**: Offline security overview of pasted HTTP requests and responses. No network calls. (Interactive)
- **`url_cookie_decoder.py`**: Decode a URL, cookie, JWT structure or query string OFFLINE; no signature verification. (Interactive)

## Binary Exploitation

Start with binary_triage.py. Use cyclic_pattern.py in your own local debugging challenge. No target binaries are executed by triage.

- **`binary_triage.py`**: Read-only triage of a local ELF binary. Never executes the challenge binary. (Interactive)
- **`crash_log_triage.py`**: Extract common crash indicators from local GDB/core-debug text without running a binary. (Interactive)
- **`cyclic_pattern.py`**: Generate a local de Bruijn cyclic test pattern or find a four-byte offset (CTF debugging). (Interactive)

## Reverse Engineering

Use string_locator.py and elf_sections.py to inspect unknown local programs without running them.

- **`elf_sections.py`**: ELF section and symbol inventory using system binutils, without executing a target. (Interactive)
- **`string_locator.py`**: Find ASCII-like strings and byte offsets in a local file without executing it. (Interactive)

## Mobile Security

Inspect APKs offline; JADX/APKTool can be installed optionally. Only run adb on your own or organizer-authorized devices.

- **`adb_device_inventory.py`**: List explicitly connected Android debug devices; only obtain properties with consent. (Interactive)
- **`apk_triage.py`**: Static read-only Android APK inventory. No install, device access or execution. (Interactive)
- **`source_indicator_scan.py`**: Review decompiled Android source for potentially sensitive code patterns without printing secret values. (Interactive)

## OSINT

Use passive URL analysis and local metadata. Log references, observations and uncertainty. Do not collect private info about real people.

- **`metadata_viewer.py`**: Inspect metadata of a local user-supplied file. No web queries. (Interactive)
- **`osint_evidence.py`**: Local OSINT evidence notebook: manual entries only, no scraping or live requests. (CLI / local default)
- **`osint_notebook.py`**: Interactive local-only evidence entry writer. No automated searching, requests or contact. (Interactive)
- **`url_structure.py`**: Offline URL and domain structural triage. Does not visit URLs or query WHOIS. (Interactive)

## Vulnerability Assessment

Prefer nmap_report_reader.py for existing scans. recon_prompt.py performs a limited scan only after explicit target confirmation and permission.

- **`nmap_report_reader.py`**: Offline Nmap XML report summary; never scans a network. (Interactive)
- **`recon_prompt.py`**: Guided front end for the tightly scoped, optional Nmap single-IP wrapper. (Interactive)
- **`tls_check.py`**: Limited certificate and HTTPS TLS handshake check of one explicitly authorised host. (Interactive)
- **`single_target_recon.sh`**: restricted Nmap single-IP port and service survey; run only for explicitly authorised targets.

## Digital Forensics

Work from copies of evidence. Record hashes, inspect archives without extracting them, and build a timestamp overview.

- **`archive_inventory.py`**: Inspect ZIP or TAR members and suspicious paths without extracting anything. (Interactive)
- **`file_timeline.py`**: Sort local file modification times for quick forensic context (not a full timeline). (Interactive)
- **`forensics_scan.py`**: Read-only initial triage of a local CTF challenge file. (Interactive)
- **`hash_manifest.py`**: Create a SHA-256 evidence inventory from files in a local directory, no uploads. (Interactive)

## Networking

pcap_quick.py reads an existing PCAP using tshark, without live sniffing. local_baseline.py examines only your own system.

- **`local_baseline.py`**: Read-only snapshot of YOUR Kali host and an optional authorised TCP port. (CLI / local default)
- **`pcap_filter_helper.py`**: Build suggested read-only tshark/Wireshark filters without launching live capture. (Interactive)
- **`pcap_quick.py`**: Interactive front end to the bundled offline tshark PCAP summary. (Interactive)
- **`pcap_summary.py`**: Read-only PCAP summary using local tshark. No live capture, payload export or network I/O. (CLI / local default)

## Password Cracking

Local candidate/wordlist hash analysis for challenge-provided hashes; no online account guesses. Advanced KDFs require separate tools.

- **`hash_analyzer.py`**: Offline, interactive hash identifier and *candidate* matcher for authorised CTF labs. (Interactive)
- **`wordlist_stats.py`**: Quick offline statistics on an authorised local wordlist; no cracking or network requests. (Interactive)

## Social Engineering

Only offline email artifacts and consented organizer scenarios; no phishing automation or unapproved contact.

- **`email_triage.py`**: Parse an offline saved email (.eml) for headers/URL indicators. No messages are sent. (Interactive)
- **`scenario_checklist.py`**: Generate a scoped social-engineering simulation evidence note; no contacting anyone. (Interactive)

## Lockpicking

Physical training guide only, no digital script. Use only organizer-designated locks and tools.

- Written activity guide only; no program is provided.

## MATLAB / Machine Learning

Light CSV dataset inspection for model work; not a replacement for MATLAB or trained ML pipelines.

- **`csv_dataset_triage.py`**: Profile a small local labelled CSV for an ML/network-traffic challenge. No training required. (Interactive)

## Attack & Defence (deferred)

As requested, this stays deferred to Wednesday night and contains a plan rather than active scripts.

- Written activity guide only; no program is provided.

