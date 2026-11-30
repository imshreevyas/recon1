#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
if [ ! -x ".venv/bin/python" ]; then
  echo "ReconDeck is not set up yet. Follow the macOS/Linux setup steps in README.md first." >&2
  exit 1
fi
exec .venv/bin/python app.py
