#!/usr/bin/env python3
"""Submit a proof.json to a local (or remote) GhostNeuron oracle.

Usage:
    python3 submit.py [proof.json] [host] [port]

Generates the benign proof with ../server/setup.sh then ../server/circuit/ezkl
if you want a baseline (it will be rejected: output <= 0). The challenge is to
craft a proof whose committed output is > 0 while keeping the 64 public inputs
identical to input.json — the debloated circuit dropped a range check, so a
field element that wraps out of range is accepted by ezkl verify.
"""
import hashlib
import socket
import sys
import time

proof_path = sys.argv[1] if len(sys.argv) > 1 else "../server/circuit/proof.json"
host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
port = int(sys.argv[3]) if len(sys.argv) > 3 else 6001

with open(proof_path) as f:
    proof = f.read().strip()

s = socket.create_connection((host, port), timeout=15)
banner = s.recv(4096).decode("utf-8", "replace")
print(banner.strip())
challenge = banner.split("SHA256(")[1].split(" + N)")[0]

nonce = 0
while int.from_bytes(
    hashlib.sha256((challenge + str(nonce)).encode()).digest(), "big"
) >> (256 - 20):
    nonce += 1
print(f"[*] PoW nonce = {nonce}")

s.sendall(f"{challenge}:{nonce}:{proof}\nEND_PROOF\n".encode())
s.settimeout(60)
resp = b""
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        resp += chunk
except socket.timeout:
    pass
print(resp.decode("utf-8", "replace"))
