#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo 'Section: API Security'
echo 'Required Kali packages: python3'
sudo apt update
sudo apt install -y python3
