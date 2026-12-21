#!/bin/sh
# Expose the Silicon Wrapped service on TCP. Usage: ./serve.sh [port] (default 6006)
PORT="${1:-6006}"
cd "$(dirname "$0")/server"
exec socat -T600 TCP-LISTEN:"$PORT",reuseaddr,fork EXEC:"python3 -u chall.py"
