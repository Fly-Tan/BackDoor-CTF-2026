# Writeup — Chainvote (Crypto, 239 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Crypto / Chainvote — 239 pts, 365 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** `nc 127.0.0.1 6003` — original endpoint is offline; see [`../recreate/`](../recreate)
- **Run it:** `cd "Crypto/Chainvote/recreate/server" && socat -T600 TCP-LISTEN:6003,reuseaddr,fork EXEC:"python3 -u chall.py"` · solver: `python3 solve/exploit.py 127.0.0.1 6003` (needs `pip3 install fpylll cysignals`)
- **Note:** the scripts below still point at the original host (`136.71.x.x`); swap in `127.0.0.1` + the local port above to run them against the recreation.

---

## Description

Proposal 2 needs unanimous stake-weighted yes votes before the Guardian will release the flag.

## Solution

The three proposal-1 Schnorr signatures derive nonces from RSA exponent `d`, the voter point and block height. The service’s `getRandom()` outputs have form `(digit_sum(g) + k)^k`. Enumerating those outputs and advancing to primes recovers `d`. A vote from a supplied key reveals its nonce and selects the correct exponent.

Each old signature gives the voter’s private key: `(s - H(d, x, height)) / e mod N`. The recovered keys match the published points and authorize yes votes for Alice, Bob and Carol. Guardian nonces below `2^250` leak six high bits each; a closest-vector lattice recovers that key. A valid release signature returns the flag.

**Process**

1. Inspect the three published proposal-1 signatures and the service's nonce derivation. Each Schnorr nonce is `H(d, voter_x, height)`, where `d` is an RSA private exponent. The flawed random generator restricts its output to `(digit_sum(g) + k)^k`.
2. Enumerate those generator outputs, advance each to the next prime and test RSA relationships. A vote made with the supplied `you` key exposes a known nonce and selects the correct `d` from the candidates.
3. Rearrange each historical Schnorr equation to recover Alice's, Bob's and Carol's scalar: `(s - H(d,x,height)) / e mod N`. Verify each scalar by multiplying the curve base point and comparing it with the published voter point before casting its yes vote.
4. The Guardian checkpoints use nonces smaller than `2^250`. Their missing top six bits turn the signatures into a hidden-number problem. Build the closest-vector lattice from 60 checkpoints, recover and verify the Guardian scalar, then sign the release order the service prints.

Recovers the restricted RSA exponent, derives voter keys from old signatures, and submits the winning votes.

```python
#!/usr/bin/env python3
"""Solve ChainVote. Run with the system Python that has sympy and fpylll.

No instance private keys or release order are written to disk.
"""

import hashlib
import json
import math
import socket
import sys
from pathlib import Path

from fpylll import CVP, IntegerMatrix, LLL
from sympy import nextprime

HOST, PORT = "136.71.32.116", 6003
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 2**256 - 2**32 - 977
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
PROMPT = b"[users|ledger|vote|checkpoint|release|quit]> "


def H(*parts):
    return int.from_bytes(hashlib.sha256("|".join(map(str, parts)).encode()).digest(), "big") % N


def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def mul(k, point=G):
    acc = None
    while k:
        if k & 1: acc = add(acc, point)
        point = add(point, point)
        k >>= 1
    return acc


def digit_power_candidates(bit_limit, k_limit, s_limit):
    for k in range(2, k_limit):
        for s in range(1, s_limit):
            g = (s + k) ** k
            if g.bit_length() > bit_limit: continue
            if sum(map(int, str(g))) == s:
                yield g


def recover_d(own_x, height, nonce, note=print):
    seen = set()
    primes = []
    for bits, ks, sums in [(640, 130, 1400), (1024, 200, 2500), (2048, 360, 5000)]:
        for g in digit_power_candidates(bits, ks, sums):
            if g in seen: continue
            seen.add(g)
            p = int(nextprime(g))
            for q in primes:
                if p == q: continue
                phi = (p - 1) * (q - 1)
                if math.gcd(65537, phi) != 1: continue
                d = pow(65537, -1, phi)
                if H(d, own_x, height) == nonce:
                    note(f"Registrar recovered from candidates up to {bits} bits")
                    return d
            primes.append(p)
        note(f"Checked registrar candidates up to {bits} bits")
    raise RuntimeError("Registrar candidates exhausted; extend the digit-power bounds")


def recover_guardian(checkpoints, pk, note=print):
    # k_i = s_i - e_i*x mod N, with 0 <= k_i < 2^250.
    limit = 1 << 250
    scale = 64
    for count in (60, 80, 100, 128):
        subset = checkpoints[:count]
        es = [H("checkpoint", tuple(c["R"]), pk, c["head"]) for c in subset]
        matrix = IntegerMatrix(count + 1, count + 1)
        for i in range(count): matrix[i, i] = N * scale
        for i, e in enumerate(es): matrix[count, i] = e * scale
        matrix[count, count] = 1
        LLL.reduction(matrix)
        target = [(c["s"] - limit // 2) * scale for c in subset] + [0]
        vector = CVP.closest_vector(matrix, target)
        x = int(vector[-1]) % N
        if mul(x) == pk and all((c["s"] - e*x) % N < limit for c, e in zip(subset, es)):
            note(f"Guardian key recovered using {count} checkpoints")
            return x
    raise RuntimeError("Guardian lattice recovery failed")


class Client:
    def __init__(self):
        self.sock = socket.create_connection((HOST, PORT), timeout=10)
        self.sock.settimeout(20)
        self.buffer = b""

    def until(self, marker):
        while marker not in self.buffer:
            chunk = self.sock.recv(65536)
            if not chunk: raise EOFError("Organizer closed connection")
            self.buffer += chunk
        before, self.buffer = self.buffer.split(marker, 1)
        return before.decode()

    def send(self, line):
        self.sock.sendall((str(line) + "\n").encode())

    def cmd(self, command):
        self.send(command)
        return self.until(PROMPT)


def parse_json_answer(answer):
    return json.loads(answer.strip().splitlines()[-1])


def main():
    c = Client()
    banner = c.until(PROMPT)
    entries = dict(line.split(" = ", 1) for line in banner.splitlines() if " = " in line)
    own_sk = int(entries["your private key"])
    guardian_pk = tuple(map(int, entries["guardian pk"].strip("()").split(",")))
    order = entries["release order"]
    users = parse_json_answer(c.cmd("users"))
    ledger = parse_json_answer(c.cmd("ledger"))

    c.send("vote")
    c.until(b"name: ")
    c.send("you")
    c.until(b"Enter your key: ")
    c.send(own_sk)
    c.until(b"yes/no: ")
    c.send("yes")
    assert "ballot mined" in c.until(PROMPT)
    own_block = parse_json_answer(c.cmd("ledger"))[-1]
    own_pk = tuple(users["you"]["pk"])
    own_ballot = tuple(own_block["ballot"])
    challenge = H(tuple(own_block["R"]), own_pk, 2, own_ballot)
    own_nonce = (own_block["s"] - challenge * own_sk) % N
    d = recover_d(own_pk[0], own_block["height"], own_nonce)

    for block in ledger:
        name = block["voter"]
        pk = tuple(users[name]["pk"])
        r = H(d, pk[0], block["height"])
        if mul(r) != tuple(block["R"]):
            raise RuntimeError("Registrar recovery failed nonce verification")
        e = H(tuple(block["R"]), pk, block["proposal"], tuple(block["ballot"]))
        sk = ((block["s"] - r) * pow(e, -1, N)) % N
        if mul(sk) != pk: raise RuntimeError("Voter key verification failed")
        c.send("vote")
        c.until(b"name: ")
        c.send(name)
        c.until(b"Enter your key: ")
        c.send(sk)
        c.until(b"yes/no: ")
        c.send("yes")
        assert "ballot mined" in c.until(PROMPT)
    print("All staked users cast yes votes")

    checkpoints = [parse_json_answer(c.cmd("checkpoint")) for _ in range(128)]
    guardian_sk = recover_guardian(checkpoints, guardian_pk)
    r = 1  # A fresh Schnorr nonce; this key is only used for this one release.
    R = G
    e = H("release", R, guardian_pk, order)
    s = (r + e * guardian_sk) % N
    c.send("release")
    for prompt, value in [(b"R.x: ", R[0]), (b"R.y: ", R[1]), (b"s: ", s)]:
        c.until(prompt)
        c.send(value)
    answer = c.until(PROMPT).strip()
    if not answer.startswith("flag{"):
        raise RuntimeError("Release did not return a flag: " + answer)
    Path("flag.txt").write_text(answer + "\n")
    print("Flag released and saved to flag.txt")
    c.send("quit")


if __name__ == "__main__":
    sys.set_int_max_str_digits(10000)
    main()
```

**Flag:** `flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}`
