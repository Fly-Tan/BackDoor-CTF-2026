#!/bin/sh
# Expose the NO HO HO terminal on TCP, matching the original nc service.
# Usage: ./serve.sh [port]   (default 6005)
PORT="${1:-6005}"
cd "$(dirname "$0")/server"
exec socat -T600 TCP-LISTEN:"$PORT",reuseaddr,fork EXEC:"python3 -u chall.py"
