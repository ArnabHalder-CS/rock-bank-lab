#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ ! -x ".venv/bin/python" ]]; then
  echo "[INFO] .venv not found. Running install_linux.sh first..."
  bash ./install_linux.sh
fi

exec ".venv/bin/python" run_lab.py "$@"
