#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo 'Section: Steganography'
echo 'Required Kali packages: python3 python3-numpy python3-pil file libimage-exiftool-perl ffmpeg'
sudo apt update
sudo apt install -y python3 python3-numpy python3-pil file libimage-exiftool-perl ffmpeg
