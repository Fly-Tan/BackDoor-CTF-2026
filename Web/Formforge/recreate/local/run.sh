#!/usr/bin/env bash
# Run Formforge natively (no Docker): the express app + the Playwright moderator bot.
#
#   ./run.sh          install deps/browser, start app on :3000 and the bot
#   ./run.sh stop     stop both
#
# The compose stack pulls mcr.microsoft.com/playwright:v1.65.1-jammy, which is
# too large for sandboxes whose Docker uses the `vfs` storage driver. Here the
# same bot.js runs against a locally installed Playwright/webkit instead.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SERVER="$(cd "$HERE/../server" && pwd)"
RUN="$HERE/.run"
mkdir -p "$RUN"

if [ "${1:-}" = "stop" ]; then
  for p in "$RUN"/*.pid; do
    [ -f "$p" ] || continue
    kill "$(cat "$p")" 2>/dev/null || true
    rm -f "$p"
  done
  sleep 1
  for port in 3000; do
    pid="$(ss -ltnpH "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)"
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  echo stopped
  exit 0
fi

export FLAG="${FLAG:-flag{local_placeholder_formforge}}"
export MOD_TOKEN="${MOD_TOKEN:-local_mod_token_change_me}"
export ORIGIN="${ORIGIN:-http://127.0.0.1:3000}"

# ---------------------------------------------------------------- deps
if [ ! -d "$SERVER/node_modules" ]; then
  echo "[deps] npm install (official registry)"
  (cd "$SERVER" && npm install --no-audit --no-fund --registry=https://registry.npmjs.org >/dev/null)
fi
if ! timeout 60 node -e "const {webkit}=require('$SERVER/node_modules/playwright'); webkit.launch().then(b=>b.close())" 2>/dev/null; then
  echo "[deps] playwright webkit + host libraries"
  (cd "$SERVER" && npx playwright install webkit)
  echo "  if launch still fails: npx playwright install-deps webkit"
fi

# ---------------------------------------------------------------- start
echo "[start] app  :3000"
(cd "$SERVER" && exec node app/server.js) >"$RUN/app.log" 2>&1 &
echo $! >"$RUN/app.pid"

echo "[start] bot  (origin $ORIGIN)"
(cd "$SERVER" && exec node bot/bot.js) >"$RUN/bot.log" 2>&1 &
echo $! >"$RUN/bot.pid"

for _ in $(seq 1 60); do
  if curl -sf -o /dev/null http://127.0.0.1:3000/; then echo "  app up"; break; fi
  sleep 0.5
done
curl -s -o /dev/null -w "  bot queue: %{http_code}\n" -H "cookie: ff_mod=$MOD_TOKEN" http://127.0.0.1:3000/api/queue
echo
echo "app: http://127.0.0.1:3000"
echo "logs: $RUN/{app,bot}.log"
