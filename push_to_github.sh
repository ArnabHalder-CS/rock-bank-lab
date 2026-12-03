#!/usr/bin/env bash
# One-shot push of this project to a GitHub repo you already created.
#
# 1. On github.com, click "New repository", name it (e.g. ledgerline-bank),
#    leave it EMPTY (no README/license/.gitignore -- this folder has its own).
#    Copy the repo's URL (either form works):
#      https://github.com/<you>/ledgerline-bank.git
#      git@github.com:<you>/ledgerline-bank.git
#
# 2. Run this script from inside the ledgerline/ folder:
#      bash push_to_github.sh https://github.com/<you>/ledgerline-bank.git
#
# That's the "one click" -- it does git init/add/commit/branch/remote/push for you.

set -e
REMOTE_URL="$1"
if [ -z "$REMOTE_URL" ]; then
  echo "Usage: bash push_to_github.sh <your-empty-github-repo-url>"
  echo "Example: bash push_to_github.sh https://github.com/yourname/ledgerline-bank.git"
  exit 1
fi

if [ ! -d .git ]; then
  git init
fi

git add .
git commit -m "Ledgerline Bank: vulnerable pentest training lab" || echo "(nothing new to commit)"
git branch -M main
git remote remove origin 2>/dev/null || true
git remote add origin "$REMOTE_URL"
git push -u origin main

echo ""
echo "Pushed. Your repo: $REMOTE_URL"
echo "Anyone who wants to pentest it should clone it and run it locally --"
echo "see README.md (pip install -r requirements.txt && python app.py)."
