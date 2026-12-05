#!/usr/bin/env bash
#
# Wi-Fi Audit Toolkit installer for Kali Linux / Debian.
#
# Usage:
#   sudo bash install.sh
#   sudo bash install.sh --uninstall
#
# Environment overrides:
#   PREFIX=/usr/local   installation prefix
#   PYTHON=python3      interpreter to use
#
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
PYTHON="${PYTHON:-python3}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

usage() {
    cat <<'EOF'
Wi-Fi Audit Toolkit installer

Usage:
  sudo bash install.sh              install dependencies and the toolkit
  sudo bash install.sh --uninstall  remove the installed toolkit
  bash install.sh --help            show this help

Environment:
  PREFIX=/usr/local   install prefix (default: /usr/local)
  PYTHON=python3      Python interpreter (default: python3)
EOF
}

if [[ "$(id -u)" -ne 0 ]]; then
    echo "[!] Run the installer with sudo: sudo bash install.sh" >&2
    exit 1
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --uninstall)
            if ! command -v make >/dev/null 2>&1; then
                echo "[!] make is required to uninstall." >&2
                exit 1
            fi
            make uninstall PREFIX="$PREFIX"
            echo "[+] wifi-audit has been removed."
            exit 0
            ;;
        *)
            echo "[!] Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! command -v apt-get >/dev/null 2>&1; then
    echo "[!] This installer supports Debian/Kali systems with apt-get." >&2
    exit 1
fi

if ! command -v make >/dev/null 2>&1; then
    echo "[*] Installing make ..."
    apt-get update
    apt-get install -y --no-install-recommends make
fi

echo "[*] Installing Kali/Debian dependencies ..."
apt-get update
apt-get install -y --no-install-recommends \
    make python3 aircrack-ng iw wireless-tools hashcat \
    hcxdumptool hcxtools reaver pixiewps

echo "[*] Checking Python sources ..."
make check PYTHON="$PYTHON"

echo "[*] Installing the toolkit to $PREFIX ..."
make install PREFIX="$PREFIX" PYTHON="$PYTHON"

echo
echo "[+] Installation complete."
echo "    Run: sudo wifi-audit --help"
if [[ "$PREFIX" != "/usr" && "$PREFIX" != "/usr/local" ]]; then
    echo "    Make sure $PREFIX/bin is on your PATH."
fi
echo
echo "    Only test networks you own or have explicit written authorization to assess."
