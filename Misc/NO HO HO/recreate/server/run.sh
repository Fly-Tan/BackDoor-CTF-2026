#!/bin/sh
# Run the NO HO HO recreation directly (stdin/stdout).
cd "$(dirname "$0")"
exec python3 -u chall.py
