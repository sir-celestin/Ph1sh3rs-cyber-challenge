#!/usr/bin/env bash
set -euo pipefail
echo 'SANReN: installing the common OFFLINE analysis dependencies using Kali apt.'
echo 'Review setup_kali.sh before running. No GitHub credentials are needed here.'
echo 'System tools are installed by apt; this script does not run pip as root.'
if [[ "${1:-}" == '--help' ]]; then
  echo 'Usage: bash setup_kali.sh [--core|--extended]';exit 0
fi
case "${1:---core}" in
  --core) packages=(python3 python3-pil python3-numpy file unzip git binutils ffmpeg libimage-exiftool-perl) ;;
  --extended) packages=(python3 python3-pil python3-numpy file unzip git binutils ffmpeg libimage-exiftool-perl nmap openssl gdb steghide binwalk tshark john hashcat adb apktool) ;;
  *) echo 'Use --core or --extended';exit 2 ;;
esac
printf 'Packages: %s\n' "${packages[*]}"
read -rp 'Proceed with sudo apt update/install? Type YES: ' approval
[[ "$approval" == YES ]] || { echo 'Cancelled'; exit 0; }
sudo apt update
sudo apt install -y "${packages[@]}"
echo 'Done. Optional JADX and zsteg may need separate installation depending on Kali release.'
echo 'Check by running: python3 check_setup.py'
