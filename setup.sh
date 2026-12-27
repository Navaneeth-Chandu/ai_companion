#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="${DIR}/.venv"

if [[ ! -d "$VENV" ]]; then
  echo "[*] Creating virtual environment at $VENV..."
  python3 -m venv "$VENV"
fi

echo "[*] Running setup inside virtual environment..."
(cd "$DIR" && exec "${VENV}/bin/python3" setup.py "$@")
