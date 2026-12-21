#!/bin/sh
set -e
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

export SCUDO_OPTIONS='release_to_os_interval_ms=-1:allocation_ring_buffer_size=0'

if [ -x "$BASE/lib/ld-linux-x86-64.so.2" ]; then
    LD_PRELOAD="$BASE/lib/libscudo.so" \
    exec "$BASE/lib/ld-linux-x86-64.so.2" --library-path "$BASE/lib" \
        "$BASE/challenge"
else
    LD_PRELOAD="$BASE/lib/libscudo.so" exec "$BASE/challenge"
fi
