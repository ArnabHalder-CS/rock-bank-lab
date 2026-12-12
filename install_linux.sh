#!/usr/bin/env bash
# ROCK BANK LAB 2.0 — Non-Root Linux Installer
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "============================================================"
echo "  ROCK BANK LAB 2.0 -- Linux Installer (Non-Root)"
echo "============================================================"

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  echo "[WARN] Running as root is not recommended for local student sessions."
  echo "       For server/VM deployment, use vm/provision.sh instead."
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is not installed. Install Python 3.10+ and python3-venv."
  exit 1
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
    print(f"[ERROR] Python 3.10+ required, found {sys.version.split()[0]}")
    sys.exit(1)
PY

if [[ ! -d ".venv" ]]; then
  echo "[1/4] Creating Python virtual environment in .venv ..."
  python3 -m venv .venv
else
  echo "[1/4] Reusing existing .venv ..."
fi

echo "[2/4] Installing required Python packages ..."
".venv/bin/python" -m pip install --upgrade pip --quiet
".venv/bin/python" -m pip install -r requirements.txt

if [[ ! -f ".env" && -f ".env.example" ]]; then
  echo "[3/4] Creating default .env configuration from .env.example ..."
  cp .env.example .env
  chmod 600 .env
else
  echo "[3/4] Environment configuration ready."
fi

echo "[4/4] Initializing clean databases and platform signing secret ..."
".venv/bin/python" run_lab.py --init-only
if [[ -f "platform/.platform_secret" ]]; then
  chmod 600 "platform/.platform_secret"
fi

chmod +x start_lab.sh stop_lab.sh reset_lab.sh

echo ""
echo "[SUCCESS] ROCK BANK LAB 2.0 Linux installation complete."
echo "Next steps:"
echo "  1. Start the lab: ./start_lab.sh"
echo "  2. Open http://127.0.0.1:8080"
echo "  3. Stop the lab:  ./stop_lab.sh"
