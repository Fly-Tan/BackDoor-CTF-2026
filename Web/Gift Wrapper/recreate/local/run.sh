#!/usr/bin/env bash
# Run the Gift Wrapper stack natively (no Docker).
#
#   ./run.sh          install deps, build the Next.js studio, start everything
#   ./run.sh stop     stop everything
#
# Entry points (same ports the compose file publishes):
#   studio  http://127.0.0.1:6012   (ingress -> cache -> web)
#   vault   http://127.0.0.1:6013   (internal notes service)
#
# Why this exists: the compose stack needs ~6 GB of Docker layers, which does not
# fit in sandboxes that use the vfs storage driver. The services themselves are
# unchanged; only nginx's upstream names (web:3000 -> 127.0.0.1:3001) differ.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SERVER="$(cd "$HERE/../server" && pwd)"
SVC="$SERVER/services"
RUN="$HERE/.run"          # pid files + logs
mkdir -p "$RUN"

# ---------------------------------------------------------------- stop
if [ "${1:-}" = "stop" ]; then
  for p in "$RUN"/*.pid; do
    [ -f "$p" ] || continue
    kill "$(cat "$p")" 2>/dev/null || true
    rm -f "$p"
  done
  for conf in nginx.cache.conf nginx.ingress.conf; do
    [ -f "$HERE/$conf" ] && nginx -s quit -c "$HERE/$conf" 2>/dev/null || true
  done
  sleep 1
  # Anything still listening on our six ports (a process started by an earlier
  # run whose pid file was lost) is matched by port rather than by name, so this
  # can never kill the shell that is running the script.
  for port in 3000 3001 1337 8080 6012 6013; do
    pid="$(ss -ltnpH "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)"
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  echo "stopped"
  exit 0
fi

# ---------------------------------------------------------------- env
set -a
# shellcheck disable=SC1091
. "$SERVER/private/flag.env"
# shellcheck disable=SC1091
. "$SERVER/private/token.env"
set +a
export NODE_ENV=production
export CHROME_PATH="${CHROME_PATH:-$(command -v chromium || command -v google-chrome)}"
export VAULT_URL="${VAULT_URL:-http://127.0.0.1:3000/}"
export APP_URL="${APP_URL:-http://127.0.0.1:6012/}"
export A_ORIGIN_HOST="${A_ORIGIN_HOST:-127.0.0.1:6012}"
export VISIT_SLEEP_MS="${VISIT_SLEEP_MS:-110000}"
export BOT_CONCURRENCY="${BOT_CONCURRENCY:-2}"
export MAX_INFLIGHT_PER_TOKEN="${MAX_INFLIGHT_PER_TOKEN:-1}"
export MAX_QUEUE="${MAX_QUEUE:-40}"
export MAX_QUEUED_PER_TOKEN="${MAX_QUEUED_PER_TOKEN:-2}"
export PER_TOKEN_BUDGET="${PER_TOKEN_BUDGET:-48}"
export TOKEN_WINDOW_MS="${TOKEN_WINDOW_MS:-3600000}"
export GLOBAL_RATE="${GLOBAL_RATE:-60}"
export GLOBAL_WINDOW_MS="${GLOBAL_WINDOW_MS:-60000}"

# ---------------------------------------------------------------- deps
for s in vault web bot; do
  if [ ! -d "$SVC/$s/node_modules" ]; then
    echo "[deps] npm ci in $s"
    if [ "$s" = "web" ]; then
      (cd "$SVC/$s" && npm ci --include=dev --no-audit --no-fund >/dev/null)
    elif [ "$s" = "bot" ]; then
      # bot/package-lock.json predates puppeteer-core 24 (the Dockerfile uses
      # npm install, not npm ci, for the same reason)
      (cd "$SVC/$s" && npm install --omit=dev --no-audit --no-fund \
         --registry=https://registry.npmjs.org >/dev/null)
    else
      (cd "$SVC/$s" && npm ci --no-audit --no-fund >/dev/null)
    fi
  fi
done
if [ ! -d "$SVC/web/.next" ]; then
  echo "[build] next build"
  (cd "$SVC/web" && npm run build)
fi

# ---------------------------------------------------------------- start
rm -rf /tmp/gw-cache-data; mkdir -p /tmp/gw-cache-data
mkdir -p /tmp/gw-cache-body /tmp/gw-cache-proxy /tmp/gw-cache-fastcgi /tmp/gw-cache-uwsgi /tmp/gw-cache-scgi

echo "[start] vault  :3000"
(cd "$SVC/vault" && exec node index.js) >"$RUN/vault.log" 2>&1 &
echo $! >"$RUN/vault.pid"

echo "[start] web    :3001"
(cd "$SVC/web" && exec node --max-http-header-size=16384 node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3001) >"$RUN/web.log" 2>&1 &
echo $! >"$RUN/web.pid"

echo "[start] cache  :8080"
nginx -c "$HERE/nginx.cache.conf"
echo "[start] ingress:6012 -> 8080, 6013 -> 3000"
nginx -c "$HERE/nginx.ingress.conf"

echo "[start] bot    :1337 (VISIT_SLEEP_MS=$VISIT_SLEEP_MS)"
(cd "$SVC/bot" && exec node bot.js) >"$RUN/bot.log" 2>&1 &
echo $! >"$RUN/bot.pid"

# ---------------------------------------------------------------- wait
wait_port() {
  for _ in $(seq 1 120); do
    if timeout 1 bash -c "</dev/tcp/127.0.0.1/$1" 2>/dev/null; then echo "  port $1 up ($2)"; return 0; fi
    sleep 0.5
  done
  echo "  port $1 FAILED ($2)"; tail -5 "$RUN/$3" 2>/dev/null; return 1
}
wait_port 3000 vault vault.log
wait_port 3001 web web.log
wait_port 1337 bot bot.log
wait_port 6012 "ingress -> cache" bot.log

echo
echo "studio : http://127.0.0.1:6012"
echo "vault  : http://127.0.0.1:6013"
echo "logs   : $RUN/{vault,web,bot}.log, /tmp/gw-cache-*.log"
