#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ -f ".rockbank.pids" ]]; then
  python3 - <<'PY'
import json, os, signal
with open(".rockbank.pids", "r", encoding="utf-8") as fh:
    data = json.load(fh)
for key in ("gateway_pid", "platform_pid", "bank_pid", "launcher_pid"):
    pid = data.get(key)
    if pid and pid != os.getpid():
        try:
            os.kill(int(pid), signal.SIGTERM)
            print(f"Stopped {key} ({pid})")
        except OSError:
            pass
PY
  rm -f .rockbank.pids
  echo "[OK] ROCK BANK LAB services stopped."
else
  echo "[INFO] No .rockbank.pids file found."
fi
