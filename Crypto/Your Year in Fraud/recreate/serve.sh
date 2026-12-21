#!/bin/sh
# Expose the zkML oracle on TCP. Usage: ./serve.sh [port] (default 6001)
# MODE=model (default): self-contained symbolic verifier.
# MODE=real: run the real ezkl verify (needs ./setup.sh first).
PORT="${1:-6001}"
cd "$(dirname "$0")/server"
MODE="${MODE:-model}" exec socat -T600 TCP-LISTEN:"$PORT",reuseaddr,fork EXEC:"python3 -u chall.py"
