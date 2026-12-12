#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PY_EXE=".venv/bin/python"
if [[ ! -x "$PY_EXE" ]]; then
  PY_EXE="python3"
fi

bash ./stop_macos.sh >/dev/null 2>&1 || true

if [[ "${1:-}" == "--full" ]]; then
  "$PY_EXE" run_lab.py --reset-bank --no-start
  "$PY_EXE" run_lab.py --reset-platform --no-start
  echo "[OK] Full factory reset complete."
else
  "$PY_EXE" run_lab.py --reset-bank --no-start
  echo "[OK] Bank target reset complete. Pass --full to also reset Academy progress."
fi
