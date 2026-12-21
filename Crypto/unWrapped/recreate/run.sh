#!/bin/sh
# Serve the unWrapped recreation. Usage: ./run.sh [port]  (default 6010)
# Regenerate the synthetic secrets/segments with: python3 make_data.py --force
set -e
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PORT="${1:-${PORT:-6010}}"
[ -f "$BASE/server/data/premium_acc_public.json" ] || python3 "$BASE/make_data.py"
cd "$BASE/server"
export UNWRAPPED_DATA_DIR="${UNWRAPPED_DATA_DIR:-$BASE/server/data}"
exec python3 -m uvicorn server:app --host "${HOST:-127.0.0.1}" --port "$PORT"
