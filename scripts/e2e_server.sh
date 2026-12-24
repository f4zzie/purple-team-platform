#!/bin/sh
# Starts the real application with a fresh database and demo data, for the browser tests.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d "${TMPDIR:-/tmp}/ptp-e2e.XXXXXX")
trap 'rm -rf "$dir"' EXIT
trap 'exit 143' INT TERM
cd "$dir"
ptp="${PTP_BIN:-$root/.venv/bin/ptp}"
PTP_SECRET_KEY=$(head -c 48 /dev/urandom | base64 | tr -d '\n')
export PTP_SECRET_KEY PTP_ENV=dev PTP_DATABASE_URL="sqlite:///$dir/e2e.db" PTP_PORT="${PTP_PORT:-8101}" PTP_LOG_LEVEL=WARNING
"$ptp" migrate
for role in admin analyst viewer; do
  printf '%s\n' "correct-horse-battery-7" | "$ptp" create-admin "$role" --role "$role"
done
"$ptp" seed-demo
"$ptp" serve &
server=$!
trap 'kill "$server" 2>/dev/null; wait "$server" 2>/dev/null; exit 143' INT TERM
wait "$server"
