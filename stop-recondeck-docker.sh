#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
docker compose down
printf 'ReconDeck stopped. Local data remains in the recondeck-data folder.\n'
