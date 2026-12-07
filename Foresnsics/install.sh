#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo 'Section: Digital Forensics'
echo 'Required Kali packages: python3 file binutils libimage-exiftool-perl'
sudo apt update
sudo apt install -y python3 file binutils libimage-exiftool-perl
