#!/usr/bin/env python3
"""
Solver for the locally recreated zkML oracle (model mode).

In model mode the proof envelope is a symbolic stand-in for an EZKL proof:
  {"input":[...64 floats...], "output":"<field hex>", "sig":sha256(...)}
The solve demonstrates the vulnerability's logic: keep the committed input
identical to the honest sample, but claim an output above the 21.3 threshold
(exploiting the removed range check / field-wrap in the real circuit).

For the REAL circuit solve, fetch the handout (../setup.sh) and follow the
README: tamper the witness output field element so it wraps mod p, then
`ezkl prove` with the shipped pk.key and submit the resulting proof.json.

Usage: python3 solve.py [host] [port]
"""
import socket, sys, json, hashlib

HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 6001
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
SCALE = 2 ** 13

HONEST_INPUT = [1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
                1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0, 1.0, 1.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0]

# claim a malicious score of 30.0 (> 21.3), encoded as a fixed-point field element
claim = int(30.0 * SCALE) % P
out_hex = format(claim, 'x')
payload = json.dumps({'input': HONEST_INPUT, 'output': out_hex}, sort_keys=True)
sig = hashlib.sha256(payload.encode()).hexdigest()
proof = {'input': HONEST_INPUT, 'output': out_hex, 'sig': sig}

s = socket.create_connection((HOST, PORT), timeout=10)
s.settimeout(3)
import time
buf = b''
t = time.time()
while time.time() - t < 3:
    try:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    except socket.timeout:
        pass
print(buf.decode('latin-1', 'replace'))
s.sendall((json.dumps(proof) + '\nEND_PROOF\n').encode())
buf = b''
t = time.time()
while time.time() - t < 5:
    try:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    except socket.timeout:
        pass
print(buf.decode('latin-1', 'replace'))
