#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo 'Section: Cryptography'
echo 'Required Kali packages: python3'
sudo apt update
sudo apt install -y python3
