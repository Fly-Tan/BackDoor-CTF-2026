#!/bin/sh
# Populate ./circuit/ from the shipped handout zip (Git-LFS tracked in ../../files/).
# The zip wraps files as ghostneuron_public/{ezkl, circuit/{...}}. We flatten so
# ./circuit/ contains ezkl + settings.json + vk.json + srs + pk.key + input.json
# + network.ezkl, which is what server.py expects.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ZIP="$HERE/../../files/ghostneuron_public.zip"
OUT="$HERE/circuit"
STAGE="$HERE/.extract_tmp"

if [ ! -f "$ZIP" ]; then
    echo "error: handout zip not found at $ZIP" >&2
    echo "If it is an LFS pointer, run: git lfs pull" >&2
    exit 1
fi

if [ -f "$OUT/ezkl" ] && [ -f "$OUT/vk.json" ] && [ -f "$OUT/pk.key" ]; then
    echo "circuit already extracted at $OUT"
    exit 0
fi

rm -rf "$STAGE"
mkdir -p "$STAGE" "$OUT"
echo "[*] extracting $ZIP"
unzip -o -q "$ZIP" -d "$STAGE"
SRC="$STAGE/ghostneuron_public"
if [ ! -d "$SRC" ]; then
    SRC=$(dirname "$(find "$STAGE" -name network.ezkl | head -1)")
fi
echo "[*] flattening $SRC -> $OUT"
cp -a "$SRC/ezkl" "$OUT/" 2>/dev/null || true
cp -a "$SRC/circuit/." "$OUT/"
chmod +x "$OUT/ezkl"
rm -rf "$STAGE"
echo "[+] ready. ezkl version:"
"$OUT/ezkl" --version 2>&1 | head -1
