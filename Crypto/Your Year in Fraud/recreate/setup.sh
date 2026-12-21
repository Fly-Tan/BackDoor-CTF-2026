#!/bin/sh
# Fetch the large handout needed for MODE=real (EZKL circuit + custom ezkl binary).
# The handout is ~124 MB and is intentionally not committed to git.
set -e
cd "$(dirname "$0")/server"
echo "[*] Downloading ghostneuron_public handout from Hugging Face ..."
python3 - <<'PY'
import urllib.request, os
base = "https://huggingface.co/datasets/ereinyes/public/resolve/main"
# The archive is linked in the challenge description; try the known zip name.
urls = [
    f"{base}/ghostneuron_public.zip",
    f"{base}/ghostneuron_public/circuit/network.ezkl",
]
os.makedirs("circuit", exist_ok=True)
try:
    urllib.request.urlretrieve(urls[0], "ghostneuron_public.zip")
    print("[*] downloaded ghostneuron_public.zip")
    import zipfile
    with zipfile.ZipFile("ghostneuron_public.zip") as z:
        z.extractall(".")
    print("[*] extracted handout")
except Exception as e:
    print("[!] automatic download failed:", e)
    print("    Manually download the handout and place circuit/ + ezkl here.")
PY
echo "[*] Done. Place circuit/ and the ezkl binary in server/ then run with MODE=real."
