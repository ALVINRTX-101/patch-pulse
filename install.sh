#!/usr/bin/env bash
# Patch Pulse one-command install (Linux only).
# Usage: ./install.sh
set -e
cd "$(dirname "$0")"

if [ "$(uname -s)" != "Linux" ]; then
  echo "Patch Pulse is Linux-only. Use a Linux host/VM, Docker, or WSL2." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 not found. Fix: sudo apt install python3 python3-venv" >&2
  exit 1
fi

echo "Installing Patch Pulse v2.1 ..."
python3 -m venv .venv
# shellcheck disable=SC1091
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  echo "Created .env from .env.example (dry-run/safe preview by default)."
fi

echo ""
echo "Done. Try it now:"
echo "  . .venv/bin/activate"
echo "  python -m app.main demo     # sample data, safe"
echo "  python -m app.main          # menu"
