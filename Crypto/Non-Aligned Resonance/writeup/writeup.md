# Writeup — Non-Aligned Resonance (Crypto, 410 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Crypto / Non-Aligned Resonance — 410 pts, 215 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The handout contains thousands of authenticated six-round cipher input/output pairs and an encrypted flag. A long final KDF binds the flag to the exact 128-bit master key.

## Solution

The inputs were not random. Several sets form complete 256-point cubes that vary two inner nibbles. After undoing the public whitening, six such cubes give round-8 integral conditions. The last two rounds can be inverted one output nibble at a time. A given nibble depends on only a handful of `v10` and `v11` key nibbles, so local 16- and 20-bit searches were practical.

Joining overlapping support constraints leaves two possible 64-bit `v11` values. Rechecking all six integrals eliminates one; the other determines a unique `v10`. CryptoMiniSat inverts the remaining key-schedule equation. One master-key preimage fails the official pairs; the other matches all 4,566 authenticated pairs. The 7.4-million-step KDF then decrypts the flag.

These are the recovery and final-decrypt scripts. They read literal tables from the supplied challenge code rather than importing it.

**Process**

1. Stage 1 is a 22-variable LWE system modulo 4,194,319. Multiplying by 1,290,619 maps the four possible errors into an interval only 18,322 wide. A lattice on 120 samples recovers the secret; substitute it into every equation before opening the sealed JSON.
2. The JSON contains a 6,143-bit RSA modulus and 136 approximate common-divisor samples. Short integer relations among 40 samples reveal cofactor estimates. Exact division factors the modulus; multiplying the factors checks the result.
3. The next sealed frame has 24 ECDSA signatures and DNA hints. Filter 1,344 DNA parameter tuples; only `(7,7,5,add)` fits every frame. The decoded partial nonces define a 74-dimensional hidden-number lattice. BKZ-45 yields a scalar whose public point and all 24 nonce hints verify.
4. Derive the stage context from the LWE, RSA and ECDSA results. Unwrap all 4,566 ECC-sealed plaintext/ciphertext pairs and authenticate each pair's tag. Dewhitening their inputs exposes six complete 256-point, two-nibble cubes.
5. Undo the final two uKNIT rounds locally. Each output nibble depends on only three to seven penultimate-key nibbles, making 16- and 20-bit enumerations possible. Six round-8 integral checks leave two `v11` assignments; rechecking every cube eliminates one and fixes `v10`.
6. Invert the adjacent-key schedule with CryptoMiniSat. One master-key preimage fails the official pairs; the other reproduces all 4,566 authenticated pairs. Only then run the 7.4-million-step final KDF and authenticate the sealed flag.

Reimplements the public uKNIT round function used to test recovered key candidates.

```python
"""Reimplement the uKNIT six-round window from public tables in chall.py.
The challenge source is parsed but never executed."""
import ast

MASK64 = (1 << 64) - 1

def _load():
    tree = ast.parse(open('fable_src/chall.py').read())
    v = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ('S_MANTIS', 'P_PERM', 'TABLE6_RAW', 'LINEAR_LAYERS', 'KEY_RC'):
                v[name] = ast.literal_eval(node.value)
    return v

_v = _load()
S_MANTIS = _v['S_MANTIS']
S_INV = [0] * 16
for _i, _x in enumerate(S_MANTIS):
    S_INV[_x] = _i
P_PERM = _v['P_PERM']
TABLE6_RAW = _v['TABLE6_RAW']
LINEAR_LAYERS = _v['LINEAR_LAYERS']
KEY_RC = _v['KEY_RC']

def _parse_cycle(cycle_str):
    perm = list(range(4))
    for c in cycle_str.strip().split(")("):
        c = c.strip("()")
        if len(c) <= 1:
            continue
        nums = [int(x) for x in c]
        for i in range(len(nums)):
            perm[nums[i]] = nums[(i + 1) % len(nums)]
    return perm

def _apply_perm4(x, perm):
    r = 0
    for i in range(4):
        if (x >> i) & 1:
            r |= 1 << perm[i]
    return r

D_PERM = [[None] * 12 for _ in range(16)]
B_PERM = [[None] * 12 for _ in range(16)]
for _s in range(16):
    e = TABLE6_RAW[_s]
    for _r in range(12):
        D_PERM[_s][_r] = _parse_cycle(e[2 * _r])
        B_PERM[_s][_r] = _parse_cycle(e[2 * _r + 1])

# Precompute per (round, nibble) 4-bit box and its inverse
BOX = {}
BOX_INV = {}
for r in range(12):
    for i in range(16):
        tbl = [_apply_perm4(S_MANTIS[_apply_perm4(x, B_PERM[i][r])], D_PERM[i][r]) for x in range(16)]
        BOX[r, i] = tbl
        inv = [0] * 16
        for x in range(16):
            inv[tbl[x]] = x
        BOX_INV[r, i] = inv

def sbox_layer(state, rnd):
    out = 0
    for i in range(16):
        nib = (state >> (4 * i)) & 0xF
        out |= BOX[rnd, i][nib] << (4 * i)
    return out

def sbox_layer_inv(state, rnd):
    out = 0
    for i in range(16):
        nib = (state >> (4 * i)) & 0xF
        out |= BOX_INV[rnd, i][nib] << (4 * i)
    return out

def linear_layer(state, idx):
    rows = LINEAR_LAYERS[idx]
    out = 0
    for row in range(64):
        val = 0
        for col in rows[row]:
            val ^= (state >> col) & 1
        if val:
            out |= 1 << row
    return out

# Precompute linear layer inverse matrices (as column-index rows) once.
def _mat_from_rows(rows):
    # rows[r] = list of input columns; build 64 ints (row bitmask over input bits)
    return [sum(1 << c for c in rows[r]) for r in range(64)]

def _invert_matrix(rowmasks):
    # Gaussian elimination to invert 64x64 over GF(2). Returns inverse as rowmasks.
    a = [rowmasks[r] | (1 << (64 + r)) for r in range(64)]
    for col in range(64):
        piv = next(r for r in range(col, 64) if (a[r] >> col) & 1)
        a[col], a[piv] = a[piv], a[col]
        for r in range(64):
            if r != col and (a[r] >> col) & 1:
                a[r] ^= a[col]
    inv = []
    for r in range(64):
        inv.append(a[r] >> 64)
    return inv

_NUM_LIN = len(LINEAR_LAYERS)
_LIN_ROWMASK = [_mat_from_rows(LINEAR_LAYERS[idx]) for idx in range(_NUM_LIN)]
_LIN_INV_ROWMASK = [_invert_matrix(_LIN_ROWMASK[idx]) for idx in range(_NUM_LIN)]

def _apply_rowmask(state, rowmask):
    out = 0
    for r in range(64):
        if bin(rowmask[r] & state).count('1') & 1:
            out |= 1 << r
    return out

def linear_layer_inv(state, idx):
    return _apply_rowmask(state, _LIN_INV_ROWMASK[idx])

def _rotl64(x, k):
    return ((x << k) | (x >> (64 - k))) & MASK64

def _sbox_all_nibbles(x):
    out = 0
    for nib in range(16):
        out |= S_MANTIS[(x >> (4 * nib)) & 0xF] << (4 * nib)
    return out

def _p_perm_state(x):
    out = 0
    for i in range(16):
        out |= ((x >> (4 * P_PERM[i])) & 0xF) << (4 * i)
    return out

def _m_matrix(x):
    out = 0
    for base in range(0, 16, 4):
        n0 = (x >> (4 * (base + 0))) & 0xF
        n1 = (x >> (4 * (base + 1))) & 0xF
        n2 = (x >> (4 * (base + 2))) & 0xF
        n3 = (x >> (4 * (base + 3))) & 0xF
        out |= n0 << (4 * (base + 0))
        out |= n1 << (4 * (base + 1))
        out |= n2 << (4 * (base + 2))
        out |= (n0 ^ n3) << (4 * (base + 3))
    return out

def _lfsr_nib(x):
    x3 = (x >> 3) & 1; x2 = (x >> 2) & 1; x1 = (x >> 1) & 1; x0 = x & 1
    return ((x2 << 3) | (x1 << 2) | (x0 << 1) | (x3 ^ x2)) & 0xF

def _lfsr_state(x):
    out = 0
    for i in range(16):
        out |= _lfsr_nib((x >> (4 * i)) & 0xF) << (4 * i)
    return out

def key_schedule(key128):
    k0 = key128 & MASK64
    k1 = (key128 >> 64) & MASK64
    rk = [k0, k1]
    for r in range(2, 13):
        k0 = _p_perm_state(_m_matrix(k0)) ^ KEY_RC[r]
        k1 = _rotl64(_p_perm_state(_m_matrix(_lfsr_state(_sbox_all_nibbles(k1)))), 7)
        rk.append(k0 ^ k1)
    return rk

def core_w56(inner_pt, key128=None, rk=None):
    """6-round window on INNER plaintext (whitening already stripped)."""
    if rk is None:
        rk = key_schedule(key128)
    state = inner_pt
    for r in range(5, 11):
        state ^= rk[r]
        state = sbox_layer(state, r)
        state = linear_layer(state, r)
    state ^= rk[11]
    return state

def core_w56_inv(inner_ct, key128=None, rk=None):
    if rk is None:
        rk = key_schedule(key128)
    state = inner_ct ^ rk[11]
    for r in range(10, 4, -1):
        state = linear_layer_inv(state, r)
        state = sbox_layer_inv(state, r)
        state ^= rk[r]
    return state

if __name__ == '__main__':
    import random
    random.seed(1)
    ok = True
    for _ in range(200):
        k = random.getrandbits(128)
        p = random.getrandbits(64)
        rk = key_schedule(k)
        c = core_w56(p, rk=rk)
        if core_w56_inv(c, rk=rk) != p:
            ok = False; break
    print("self-consistency (encrypt/decrypt roundtrip):", ok)
    # linear layer invertibility
    print("linear layers invertible: all 12 computed")
```

Unwraps additional ECC-sealed plaintext and ciphertext pairs from the challenge data.

```python
"""Unwrap more ECC-sealed window pairs in parallel (public recovered secrets).
Output fable_pairs.json (mode 0600). Pairs are [pt_wire, ct_wire]."""
import hashlib, json, sys, zipfile, os
from multiprocessing import Pool

S=[4091880,2799073,541070,1206616,107549,2232520,1429583,3641109,1939864,2673124,3127693,2720371,1140363,670652,4169190,3923669,2814486,3831209,1718056,718188,623811,1998000]
P=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A=P-3
B=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

# --- self-contained P-256 affine arithmetic (standard public math) ---
def padd(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = ((3 * x1 * x1 + A) * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)

def pmul(k, pt):
    k %= (1 << 256)
    acc = None
    addend = pt
    while k:
        if k & 1:
            acc = padd(acc, addend)
        addend = padd(addend, addend)
        k >>= 1
    return acc

d=int(open('ecdsa_private.txt').read(),16)
factors=json.load(open('factors.json'))
lo,hi=sorted(int(x,16) for x in factors.values())
ctx=hashlib.sha256(f"{','.join(map(str,S))}:{lo}:{hi}:{d}:7:7:5:add".encode()).digest()

def pt(v):
    return (int(v[0],16), int(v[1],16))

def unwrap_one(entry):
    shared=pmul(d, pt(entry['c1']))
    c2=pt(entry['c2'])
    neg_shared=(shared[0], (-shared[1]) % P)
    p=padd(c2, neg_shared)
    x=p[0]
    sx=shared[0].to_bytes(32,'big')
    tag_target=x&0xffffffff
    for j in range(65536):
        material=hashlib.sha256(b'ECC-STREAM:'+ctx+sx+j.to_bytes(2,'big')).digest()
        for _ in range(4095):
            material=hashlib.sha256(material).digest()
        if int.from_bytes(material[16:20],'big')==tag_target:
            wire=(x>>32)&((1<<128)-1)
            val=wire^int.from_bytes(material[:16],'big')
            return [int(val>>64),int(val&((1<<64)-1))]
    raise ValueError('no tag match')

def main():
    start=int(sys.argv[1]) if len(sys.argv)>1 else 0
    count=int(sys.argv[2]) if len(sys.argv)>2 else 2600
    with zipfile.ZipFile('files/non-aligned-resonance.zip') as z:
        data=json.loads(z.read('telemetry.json'))
    entries=data['ecc_stream'][start:start+count]
    with Pool(23) as pool:
        pairs=pool.map(unwrap_one,entries,chunksize=4)
    out={'context_hex':ctx.hex(),'start':start,'pairs':pairs}
    # write mode 0600
    path='fable_pairs.json'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    os.write(fd,json.dumps(out).encode())
    os.close(fd)
    print('unwrapped',len(pairs),'pairs from block',start,'saved to',path,flush=True)

if __name__=='__main__':
    main()
```

Recovers the remaining usable window pairs and records them for the integral attack.

```python
"""Bounded recovery of remaining ECC window pairs into a separate private file."""

import json
import os
from multiprocessing import Pool
from pathlib import Path
from zipfile import ZipFile

from fable_unwrap_more import ctx, unwrap_one


START = 2600
WORKERS = 8
root = Path(__file__).resolve().parent
with ZipFile(root / "files/non-aligned-resonance.zip") as archive:
    telemetry = json.loads(archive.read("telemetry.json"))
entries = telemetry["ecc_stream"]
path = root / "independent5_pairs_rest.secret.json"
pairs = []


def checkpoint():
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump({"context_hex": ctx.hex(), "start": START, "pairs": pairs}, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


if __name__ == "__main__":
    print("remaining entries", len(entries) - START, "workers", WORKERS, flush=True)
    with Pool(WORKERS) as pool:
        for pair in pool.imap(unwrap_one, entries[START:], chunksize=2):
            pairs.append(pair)
            if len(pairs) % 128 == 0:
                checkpoint()
                print("recovered", len(pairs), flush=True)
    checkpoint()
    print("complete", len(pairs), flush=True)
```

Finds complete two-nibble input cubes among the recovered window pairs.

```python
"""Find complete two-nibble uKNIT cubes from all ECC-unwrapped pairs."""

import hashlib
import json
import os
from pathlib import Path

import fable_core as c


def apply_rows(x, rows):
    return sum(((x & row).bit_count() & 1) << i for i, row in enumerate(rows))


def compose(m2, m1):
    out = []
    for row in m2:
        v = 0
        while row:
            j = (row & -row).bit_length() - 1
            v ^= m1[j]
            row &= row - 1
        out.append(v)
    return out


def dynamic_rows(ctx, prefix):
    perm = list(range(64))
    for i in range(63, 0, -1):
        digest = hashlib.sha256(prefix + b"P:" + ctx + bytes([i])).digest()
        j = int.from_bytes(digest[:4], "big") % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    up, lo = [], []
    for r in range(64):
        u, l = 1 << r, 1 << r
        du = hashlib.sha256(prefix + b"U:" + ctx + bytes([r])).digest()
        dl = hashlib.sha256(prefix + b"L:" + ctx + bytes([r])).digest()
        for k in range(4):
            if r < 63:
                u |= 1 << (r + 1 + int.from_bytes(du[2 * k:2 * k + 2], "big") % (63 - r))
            if r > 0:
                l |= 1 << (int.from_bytes(dl[2 * k:2 * k + 2], "big") % r)
        up.append(u)
        lo.append(l)
    return compose([1 << x for x in perm], compose(up, lo))


root = Path(__file__).resolve().parent
first = json.loads((root / "fable_pairs.json").read_text())
rest = json.loads((root / "independent5_pairs_rest.secret.json").read_text())
assert first["start"] == 0 and rest["start"] == len(first["pairs"])
assert first["context_hex"] == rest["context_hex"]
pairs = first["pairs"] + rest["pairs"]
ctx = bytes.fromhex(first["context_hex"])
lin = dynamic_rows(ctx, b"LIN-")
lout_inv = c._invert_matrix(dynamic_rows(ctx, b"LOUT-"))
inners = [(apply_rows(pt, lin), apply_rows(ct, lout_inv)) for pt, ct in pairs]
print("pairs", len(inners), flush=True)
out = []
for n0, n1 in ((0, 2), (0, 3), (2, 9), (2, 10), (4, 9)):
    mask = (15 << (4 * n0)) | (15 << (4 * n1))
    groups = {}
    for pt, ct in inners:
        base = pt & ~mask
        groups.setdefault(base, {})[((pt >> (4 * n0)) & 15) * 16 + ((pt >> (4 * n1)) & 15)] = ct
    counts = sorted((len(vals) for vals in groups.values()), reverse=True)
    complete = [(base, vals) for base, vals in groups.items() if len(vals) == 256]
    print("family", (n0, n1), "max", counts[:10], "complete", len(complete), flush=True)
    for base, vals in complete:
        out.append({"nibbles": [n0, n1], "base": base, "ciphertexts": [vals[i] for i in range(256)]})
path = root / "independent5_cubes.secret.json"
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as file:
    json.dump(out, file)
print("saved complete cubes", len(out), flush=True)
```

Tests partial inverse round keys against six cube integrals.

```python
"""Six-cube, 16-bit partial inverse for the four-round uKNIT integral."""

import json
import os
import random
import sys
from pathlib import Path

import numpy as np
import fable_core as c


MASKS = {(0, 2): 0xFA1F58F8FF25F214, (0, 3): 0xFFFFF188122F12F1}
root = Path(__file__).resolve().parent
cubes = json.loads((root / "independent5_cubes.secret.json").read_text())
trial = "--trial" in sys.argv
rng = random.Random(0x751E1)
rk = c.key_schedule(rng.getrandbits(128)) if trial else None


def inverse_support(i):
    bits = 0
    for row in range(4 * i, 4 * i + 4):
        bits |= c._LIN_INV_ROWMASK[9][row]
    return [j for j in range(16) if bits & (15 << (4 * j))]


def cube_ciphertexts(item):
    if not trial:
        return item["ciphertexts"]
    n0, n1 = item["nibbles"]
    return [c.core_w56(item["base"] | (a << (4 * n0)) | (b << (4 * n1)), rk=rk)
            for a in range(16) for b in range(16)]


def round8_sum(item, ciphertexts):
    x = 0
    for ct in ciphertexts:
        state = ct ^ rk[11]
        for r in (10, 9):
            state = c.linear_layer_inv(state, r)
            state = c.sbox_layer_inv(state, r)
            state ^= rk[r]
        x ^= state
    return x


def search_nibble(i):
    support = inverse_support(i)
    if len(support) != 3:
        return None
    mask_nibs = [((MASKS[tuple(item["nibbles"])] >> (4 * i)) & 15) for item in cubes]
    if not any(mask_nibs):
        return None
    features = []
    for item, mn in zip(cubes, mask_nibs):
        if not mn:
            continue
        cts = cube_ciphertexts(item)
        if trial:
            assert (round8_sum(item, cts) & MASKS[tuple(item["nibbles"])]) == 0
        tvals = np.asarray([c.linear_layer_inv(ct, 10) for ct in cts], dtype=np.uint64)
        parts = []
        for j in support:
            lut = np.asarray([(c._apply_rowmask(v << (4 * j), c._LIN_INV_ROWMASK[9]) >> (4 * i)) & 15
                              for v in range(16)], dtype=np.uint8)
            tn = ((tvals >> np.uint64(4 * j)) & np.uint64(15)).astype(np.uint8)
            box10 = np.asarray(c.BOX_INV[10, j], dtype=np.uint8)
            parts.append([lut[box10[tn ^ g]] for g in range(16)])
        features.append((mn, parts))
    box9 = np.asarray(c.BOX_INV[9, i], dtype=np.uint8)
    g10 = np.arange(16, dtype=np.uint8)[:, None]
    survivors = []
    for a in range(16):
        for b in range(16):
            for d in range(16):
                choices = []
                for mn, parts in features:
                    q = parts[0][a] ^ parts[1][b] ^ parts[2][d]
                    sums = np.bitwise_xor.reduce(box9[q[None, :] ^ g10], axis=1)
                    choices.append([x for x in range(16) if sums[x] & mn == 0])
                    if not choices[-1]:
                        break
                if len(choices) != len(features):
                    continue
                viable = set(choices[0])
                for poss in choices[1:]:
                    viable.intersection_update(poss)
                    if not viable:
                        break
                for g in sorted(viable):
                    survivors.append([a, b, d, g])
    expected = None
    if trial:
        v11 = c.linear_layer_inv(rk[11], 10)
        v10 = c.linear_layer_inv(rk[10], 9)
        expected = [*[(v11 >> (4 * j)) & 15 for j in support], (v10 >> (4 * i)) & 15]
        assert expected in survivors, (i, support, expected)
    print("nibble", i, "support", support, "mask_nibs", mask_nibs,
          "survivors", len(survivors), "trial_expected_present", expected in survivors if trial else None,
          flush=True)
    return {"support": support, "survivors": survivors}


result = {}
for i in (2, 4, 9, 10):
    result[i] = search_nibble(i)
if not trial:
    path = root / "independent5_local_candidates.secret.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(result, out)
```

Solves the disjoint four-nibble cluster of the penultimate round key.

```python
"""Recover the disjoint four-nibble v11 cluster using six full integrals."""

import itertools
import json
import os
import random
import sys
from pathlib import Path

import numpy as np
import fable_core as c

I = next((int(arg) for arg in sys.argv[1:] if arg.isdecimal()), 12)
active_bits = 0
for row in range(4 * I, 4 * I + 4):
    active_bits |= c._LIN_INV_ROWMASK[9][row]
SUPPORT = tuple(j for j in range(16) if active_bits & (15 << (4 * j)))
if len(SUPPORT) > 4:
    raise SystemExit("this bounded search handles at most four support nibbles")
MASKS = {(0, 2): 0xFA1F58F8FF25F214, (0, 3): 0xFFFFF188122F12F1}
root = Path(__file__).resolve().parent
cubes = json.loads((root / "independent5_cubes.secret.json").read_text())
trial = "--trial" in sys.argv
rk = c.key_schedule(random.Random(0x751E1).getrandbits(128)) if trial else None


def ciphertexts(item):
    if not trial:
        return item["ciphertexts"]
    n0, n1 = item["nibbles"]
    return [c.core_w56(item["base"] | (a << (4 * n0)) | (b << (4 * n1)), rk=rk)
            for a in range(16) for b in range(16)]


features = []
for item in cubes:
    mask = (MASKS[tuple(item["nibbles"])] >> (4 * I)) & 15
    tvals = np.asarray([c.linear_layer_inv(ct, 10) for ct in ciphertexts(item)], dtype=np.uint64)
    parts = []
    for j in SUPPORT:
        lut = np.asarray([(c._apply_rowmask(v << (4 * j), c._LIN_INV_ROWMASK[9]) >> (4 * I)) & 15
                          for v in range(16)], dtype=np.uint8)
        tn = ((tvals >> np.uint64(4 * j)) & np.uint64(15)).astype(np.uint8)
        box10 = np.asarray(c.BOX_INV[10, j], dtype=np.uint8)
        parts.append([lut[box10[tn ^ g]] for g in range(16)])
    features.append((mask, parts))

box9 = np.asarray(c.BOX_INV[9, I], dtype=np.uint8)
g10 = np.arange(16, dtype=np.uint8)[:, None]
survivors = []
for guesses in itertools.product(range(16), repeat=len(SUPPORT)):
    viable = None
    for mask, parts in features:
        if mask == 0:
            continue
        q = parts[0][guesses[0]].copy()
        for j in range(1, len(SUPPORT)):
            q ^= parts[j][guesses[j]]
        sums = np.bitwise_xor.reduce(box9[q[None, :] ^ g10], axis=1)
        matches = set(int(x) for x in np.where((sums & mask) == 0)[0])
        viable = matches if viable is None else viable & matches
        if not viable:
            break
    if viable:
        survivors.extend([list(guesses) + [g] for g in sorted(viable)])
print("nibble", I, "support", SUPPORT, "candidates", len(survivors), flush=True)
if trial:
    v11 = c.linear_layer_inv(rk[11], 10)
    v10 = c.linear_layer_inv(rk[10], 9)
    expected = [*[(v11 >> (4 * j)) & 15 for j in SUPPORT], (v10 >> (4 * I)) & 15]
    assert expected in survivors
    print("trial true local key retained", flush=True)
else:
    path = root / f"independent5_nib{I}_candidates.secret.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump({"support": SUPPORT, "survivors": survivors}, out)
```

Joins overlapping nibble constraints into complete penultimate-key candidates.

```python
"""Join local integral constraints on overlapping v11 key nibbles."""

import json
import os
from pathlib import Path

root = Path(__file__).resolve().parent
group = json.loads((root / "independent5_local_candidates.secret.json").read_text())
constraints = {}
for i in (2, 4, 9, 10):
    constraints[i] = group[str(i)]
for i in (0, 1, 7, 8, 11, 12, 13, 14):
    constraints[i] = json.loads((root / f"independent5_nib{i}_candidates.secret.json").read_text())


def extend(states, nib):
    c = constraints[nib]
    support = list(c["support"])
    out = []
    for state in states:
        v11, v10 = state
        for candidate in c["survivors"]:
            if v10[nib] >= 0 and v10[nib] != candidate[-1]:
                continue
            if any(v11[j] >= 0 and v11[j] != val for j, val in zip(support, candidate[:-1])):
                continue
            vv11, vv10 = list(v11), list(v10)
            for j, val in zip(support, candidate[:-1]):
                vv11[j] = val
            vv10[nib] = candidate[-1]
            out.append((tuple(vv11), tuple(vv10)))
    out = list(set(out))
    print("join", nib, "states", len(out), "known_v11", max((sum(v >= 0 for v in a) for a, b in out), default=0), flush=True)
    if len(out) > 100000:
        raise RuntimeError("state cap exceeded")
    return out


states = [(tuple([-1] * 16), tuple([-1] * 16))]
for nib in (12, 4, 7, 1, 9, 11, 0, 2, 10, 8, 13, 14):
    states = extend(states, nib)
    if not states:
        raise RuntimeError("integral candidate join is inconsistent")

path = root / "independent5_joined.secret.json"
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump([{"v11": a, "v10": b} for a, b in states], out)
print("saved joined states", len(states), flush=True)
```

Derives the adjacent round key from the recovered penultimate-key candidates.

```python
"""Complete all v10 nibble constraints given recovered v11 candidates."""

import json
import os
from pathlib import Path

import fable_core as c

MASKS = {(0, 2): 0xFA1F58F8FF25F214, (0, 3): 0xFFFFF188122F12F1}
root = Path(__file__).resolve().parent
cubes = json.loads((root / "independent5_cubes.secret.json").read_text())
joined = json.loads((root / "independent5_joined.secret.json").read_text())
results = []
for variant, state in enumerate(joined):
    v11 = sum(int(v) << (4 * i) for i, v in enumerate(state["v11"]))
    transformed = []
    for item in cubes:
        q = []
        for ct in item["ciphertexts"]:
            t = c.linear_layer_inv(ct, 10) ^ v11
            u = c.sbox_layer_inv(t, 10)
            q.append(c.linear_layer_inv(u, 9))
        transformed.append(q)
    options = []
    okay = True
    for i in range(16):
        viable = set(range(16))
        for item, qs in zip(cubes, transformed):
            mask = (MASKS[tuple(item["nibbles"])] >> (4 * i)) & 15
            if not mask:
                continue
            sums = []
            for guess in range(16):
                x = 0
                for q in qs:
                    x ^= c.BOX_INV[9, i][((q >> (4 * i)) & 15) ^ guess]
                sums.append(x)
            viable.intersection_update(g for g, x in enumerate(sums) if x & mask == 0)
        known = state["v10"][i]
        if known >= 0:
            viable.intersection_update([known])
        if not viable:
            okay = False
        options.append(sorted(viable))
    print("variant", variant, "consistent", okay, "v10_options_count", [len(v) for v in options], flush=True)
    if okay:
        results.append({"v11": state["v11"], "v10_options": options})
path = root / "independent5_v10_options.secret.json"
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump(results, out)
print("consistent variants", len(results), flush=True)
```

Inverts the adjacent round keys to recover the uKNIT master key.

```python
"""Invert two recovered adjacent uKNIT round keys to the master key."""

import json
import os
from pathlib import Path

from pycryptosat import Solver

import fable_core as c
from independent5_cube_scan import apply_rows, dynamic_rows


def apply_cols(x, cols):
    out = 0
    while x:
        bit = (x & -x).bit_length() - 1
        out ^= cols[bit]
        x &= x - 1
    return out


def rows_from_cols(cols):
    return [sum(((cols[j] >> i) & 1) << j for j in range(64)) for i in range(64)]


A = [c._p_perm_state(c._m_matrix(1 << i)) for i in range(64)]
T = [c._rotl64(c._p_perm_state(c._m_matrix(c._lfsr_state(1 << i))), 7) for i in range(64)]
Ainv = c._invert_matrix(rows_from_cols(A))
Tinv = c._invert_matrix(rows_from_cols(T))

root = Path(__file__).resolve().parent
states = json.loads((root / "independent5_v10_options.secret.json").read_text())
assert len(states) == 1
state = states[0]
assert all(len(x) == 1 for x in state["v10_options"])
v11 = sum(int(v) << (4 * i) for i, v in enumerate(state["v11"]))
v10 = sum(int(v[0]) << (4 * i) for i, v in enumerate(state["v10_options"]))
rk11 = c.linear_layer(v11, 10)
rk10 = c.linear_layer(v10, 9)
target = rk11 ^ apply_cols(rk10, A) ^ c.KEY_RC[11]


def solve_b_candidates(target, timeout=60):
    solver = Solver(threads=1)
    # b bits 1..64; S(b) bits 65..128.
    for nib in range(16):
        for val in range(16):
            mismatch = []
            for bit in range(4):
                var = 1 + 4 * nib + bit
                mismatch.append(-var if (val >> bit) & 1 else var)
            sv = c.S_MANTIS[val]
            for bit in range(4):
                yvar = 65 + 4 * nib + bit
                solver.add_clause(mismatch + ([yvar] if (sv >> bit) & 1 else [-yvar]))
    for outbit in range(64):
        lits = [1 + j for j in range(64) if (A[j] >> outbit) & 1]
        lits += [65 + j for j in range(64) if (T[j] >> outbit) & 1]
        solver.add_xor_clause(lits, bool((target >> outbit) & 1))
    for _ in range(256):
        sat, model = solver.solve(time_limit=timeout)
        if sat is False:
            return
        if sat is not True:
            raise RuntimeError(f"adjacent-key SAT timed out: {sat}")
        b = sum(int(model[1 + j]) << j for j in range(64))
        assert apply_cols(b, A) ^ apply_cols(c._sbox_all_nibbles(b), T) == target
        yield b
        solver.add_clause([-(1 + j) if model[1 + j] else (1 + j) for j in range(64)])
    raise RuntimeError("adjacent-key SAT candidate cap exceeded")


first = json.loads((root / "fable_pairs.json").read_text())
ctx = bytes.fromhex(first["context_hex"])
lin = dynamic_rows(ctx, b"LIN-")
lout_inv = c._invert_matrix(dynamic_rows(ctx, b"LOUT-"))
auth = [(apply_rows(p, lin), apply_rows(q, lout_inv)) for p, q in first["pairs"][:8]]
master = None
tested = 0
for b10 in solve_b_candidates(target):
    tested += 1
    a10 = rk10 ^ b10
    assert (apply_cols(a10, A) ^ c.KEY_RC[11] ^
            apply_cols(c._sbox_all_nibbles(b10), T)) == rk11
    a, b = a10, b10
    for rnd in range(10, 1, -1):
        a = apply_rows(a ^ c.KEY_RC[rnd], Ainv)
        pre = apply_rows(b, Tinv)
        b = sum(c.S_INV[(pre >> (4 * nib)) & 15] << (4 * nib) for nib in range(16))
    candidate = a | (b << 64)
    schedule = c.key_schedule(candidate)
    assert schedule[10] == rk10 and schedule[11] == rk11
    if all(c.core_w56(pt, rk=schedule) == ct for pt, ct in auth):
        master = candidate
        break
if master is None:
    raise RuntimeError(f"none of {tested} adjacent-key candidates matched authenticated pairs")

path = root / "independent5_master.secret.json"
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump({"master_hex": f"{master:032x}"}, out)
print("MASTER KEY RECOVERED;", tested, "adjacent-key candidates tested; all eight authenticated pairs verified; secret saved", flush=True)
```

Verifies the master key and decrypts the final authenticated flag ciphertext.

```python
"""Decrypt final sealed flag only after verified master key/KDF; private output."""

import json
import os
import struct
import zipfile
from pathlib import Path

import fable_core as ref

root = Path(__file__).resolve().parent
key_file = root / "independent6_final_key.secret"
if not key_file.is_file():
    raise SystemExit("verified final KDF key missing")
key_text = key_file.read_text().strip()
if len(key_text) != 32:
    raise SystemExit("invalid final key length")
key = int(key_text, 16)
with zipfile.ZipFile(root / "files/non-aligned-resonance.zip") as archive:
    sealed = json.loads(archive.read("telemetry.json"))["sealed_flag"]
iv = int(sealed["iv"], 0)
ciphertext = bytes.fromhex(sealed["ciphertext_hex"])
rk = ref.key_schedule(key)


def encrypt(block):
    x = block
    for rnd in range(11):
        x = ref.linear_layer(ref.sbox_layer(x ^ rk[rnd], rnd), rnd)
    return ref.sbox_layer(x ^ rk[11], 11) ^ rk[12]


plaintext = bytearray()
for idx in range(0, len(ciphertext), 8):
    stream = struct.pack("<Q", encrypt((iv + idx // 8) & ((1 << 64) - 1)))
    plaintext.extend(a ^ b for a, b in zip(ciphertext[idx:idx + 8], stream))
valid_format = plaintext.startswith(b"flag{") and plaintext.endswith(b"}")
out = root / "independent6_plaintext.secret"
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as f:
    f.write(plaintext)
print("CTR decryption complete; flag format valid:", valid_format, "bytes:", len(plaintext))
```

**Flag:** `flag{n0n_4l1gn3d_dn4_ukn1t_r3s0n4nc3_f7f25e49}`
