#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo 'Section: Networking'
echo 'Required Kali packages: python3 iproute2 nmap'
sudo apt update
sudo apt install -y python3 iproute2 nmap
