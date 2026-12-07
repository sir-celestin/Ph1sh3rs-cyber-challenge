# Steganography

For images: stego_triage.py, then image_channels.py or msb_extract.py. For sound: wav_triage.py, audio_workbench.py. BMP repair always creates a COPY.

## Scripts

### `audio_workbench.py`

Ask for an audio file and optionally create a spectrogram PNG or WAV via ffmpeg.

Run: `python3 audio_workbench.py`. The script asks for a file path or text when needed.

### `bmp_check_repair.py`

SANReN CTF helper: inspect and optionally repair a simple 24-bit BMP.

Run: `python3 bmp_check_repair.py`. The script asks for a file path or text when needed.

### `image_channels.py`

Export individual RGB channels and basic least-significant-bit visualizations from a local image.

Run: `python3 image_channels.py`. The script asks for a file path or text when needed.

### `msb_extract.py`

Extract true pixel bit planes from local RGB CTF images (PNG/BMP recommended).

Run: `python3 msb_extract.py`. The script asks for a file path or text when needed.

### `stego_triage.py`

Read-only local stego/file triage. No extraction, execution or network calls.

Run: `python3 stego_triage.py`. The script asks for a file path or text when needed.

### `wav_triage.py`

Read-only WAV/RIFF inspection: channels, duration, unusual chunks and trailing bytes.

Run: `python3 wav_triage.py`. The script asks for a file path or text when needed.

## Kali requirements

This folder has its own `apt-packages.txt`, `requirements.txt`, and `install.sh`.

To install required system packages on Kali (review before running):

```bash
cd 02_Steganography
bash install.sh
```

These scripts were tested on example inputs. Tool versions, codecs and challenge formats vary. Optional executables may not be installed.

## Security boundary

Operate only on your own local challenge files or explicitly approved competition targets. Outputs are hints, not guaranteed findings or flags.
