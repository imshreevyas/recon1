#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
command -v docker >/dev/null 2>&1 || {
  echo "Docker was not found. Install Docker Engine or Docker Desktop first." >&2
  exit 1
}
docker info >/dev/null 2>&1 || {
  echo "Docker is installed but not running. Start Docker and retry." >&2
  exit 1
}
mkdir -p recondeck-data
export RECONDECK_UID="$(id -u)"
export RECONDECK_GID="$(id -g)"
docker compose pull
docker compose up -d
printf '\nReconDeck is starting at http://127.0.0.1:8888\n'
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open http://127.0.0.1:8888 >/dev/null 2>&1 &
elif command -v open >/dev/null 2>&1; then
  open http://127.0.0.1:8888 >/dev/null 2>&1 &
fi
