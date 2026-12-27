#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="${DIR}/.venv"

# Prefer Python 3.11-3.13 so packages like onnxruntime/openwakeword have wheels.
PY_BIN=""
for candidate in python3.13 python3.12 python3.11 python3; do
  if command -v "$candidate" >/dev/null 2>&1; then
    PY_BIN="$candidate"
    break
  fi
done
if [[ -z "$PY_BIN" ]]; then
  echo "Error: Python 3 is required." >&2
  exit 1
fi

if [[ ! -d "$VENV" ]]; then
  echo "[*] Creating virtual environment at $VENV using $PY_BIN ($("$PY_BIN" --version))..."
  "$PY_BIN" -m venv "$VENV"
fi

echo "[*] Installing Python dependencies..."
(cd "$DIR" && exec "${VENV}/bin/python3" setup.py "$@")
