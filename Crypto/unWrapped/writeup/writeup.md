# Writeup — unWrapped (Crypto, 494 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Crypto / unWrapped — 494 pts, 59 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** `http://127.0.0.1:6010` — original endpoint is offline; see [`../recreate/`](../recreate)
- **Run it:** `cd "Crypto/unWrapped/recreate" && ./run.sh`

---

## Description

The recap site has a premium stream protected by a custom ML-DSA-style verifier and a KEM. The goal is to get one creator-only key response and decrypt the video.

## Solution

The signature parser reads signed 21-bit `z` slots but checks only their low 18 bits. Each coefficient therefore has eight legal lifts. A 512-dimensional scaled lattice models the public relation. After BKZ reduction, the commitment is chosen first to fix the challenge hash. A 4,096-target sweep at beta-40 tour-50 found a Babai point with 256 encodable coefficients and 38 hints accepted by the unmodified verifier.

An offline message confirmed the method before any live nonce was minted. Eight disjoint nonce-specific sweeps produced locally valid signatures. One `/api/get-key` request returned wrapped KEM material. Decapsulation and AES-GCM authentication succeeded; all three transport-stream segments had 188-byte sync. The late video frames showed the flag. The stylized zero in its first word was checked visually against OCR.

The forging and decrypting code is below. The supplied `crypto` package and public profile are challenge inputs.

**Process**

1. Read the custom verifier rather than attacking ML-DSA key recovery first. It sign-extends each packed 21-bit `z` slot but checks only `raw & ((1<<18)-1)`. The polynomial calculation still uses the full signed value. This gives eight accepted high-bit lifts per coefficient.
2. Form the public relation between `A*z`, the challenge polynomial and the desired commitment buckets. Choose the commitment before hashing it into `c`; otherwise the lattice target changes after the search. Scale the 512-dimensional lattice so the coefficient and bucket-error bounds are comparable.
3. Reduce the reusable public basis with BKZ. For each nonce-specific challenge, try many commitment targets and use Babai to find nearby lattice points. Reject any point that cannot be encoded or exceeds the hint limit, then run the unmodified organizer verifier locally.
4. The successful beta-40 tour-50 checkpoint produced a point with all 256 coefficients encodable and 38 hints, below the limit of 40. An offline control passed before the live nonce was minted; eight disjoint live sweeps produced locally valid signatures.
5. Send one valid signature to `/api/get-key`. Decapsulate its KEM response and authenticate the AES-GCM-wrapped stream keys. Decrypt all three video segments, check 188-byte transport-stream packet sync, and read the flag from the late frames.

Models the verifier's signed-slot bug as exact mixed-integer constraints and finds a legal signature.

```python
#!/usr/bin/env python3
"""Exact MILP experiment for the ML-DSA packed-z forgery.

This is intentionally independent of the existing lattice reducers.  It asks
SCIP for any integer point in the verifier's large modular box, then subjects
the result to the unmodified organizer verifier.  The default is an offline
deterministic control; pass ``--real`` to use the public challenge key and an
explicit offline message.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import time
from dataclasses import replace
from pathlib import Path

import numpy as np
from pyscipopt import Model, quicksum


HERE = Path(__file__).resolve().parent
HANDOUT = HERE / "handout" / "unWrapped"
sys.path.insert(0, str(HANDOUT))

from crypto import mldsa  # noqa: E402
from crypto.ntt import intt, negacyclic_matrix, ntt, ntt_mul, poly_add  # noqa: E402
from crypto.params import MLDSA_CHALLENGE  # noqa: E402


def centered(x: int, q: int) -> int:
    x %= q
    return x - q if x > q // 2 else x


def ceildiv(a: int, b: int) -> int:
    return -((-a) // b)


def coefficient_matrix(rho: bytes, p) -> np.ndarray:
    """Return the exact coefficient-domain matrix z -> A*z mod q."""
    ahat = mldsa.expand_a(rho, p)
    blocks = [[None] * p.l for _ in range(p.k)]
    for i in range(p.k):
        for j in range(p.l):
            coeff = [centered(x, p.q) for x in intt(ahat[i][j], p.q)]
            blocks[i][j] = np.asarray(negacyclic_matrix(coeff), dtype=object)
    return np.block(blocks)


def ring_target(pk: dict, msg: bytes, w1, p) -> tuple[bytes, list[int]]:
    rho = bytes.fromhex(pk["rho"])
    tr = hashlib.shake_256(mldsa.encode_pk(rho, pk["t1"], p)).digest(64)
    mu = hashlib.shake_256(tr + msg).digest(64)
    c_tilde = hashlib.shake_256(mu + mldsa.encode_w1(w1, p)).digest(p.c_tilde_bytes)
    c = mldsa.sample_in_ball(c_tilde, p)
    chat = ntt(c, p.q)
    out = []
    for i in range(p.k):
        tscaled = [(x << p.d) % p.q for x in pk["t1"][i]]
        prod = intt(ntt_mul(chat, ntt(tscaled, p.q), p.q), p.q)
        out.extend(prod)
    return c_tilde, out


def validate_matrix(M: np.ndarray, rho: bytes, p) -> None:
    # Deterministic non-small vector catches block/rotation/sign mistakes.
    zflat = [centered(int.from_bytes(hashlib.shake_256(b"matrix-check" + i.to_bytes(2, "little")).digest(4), "little"), p.q)
             for i in range(p.l * p.n)]
    zvec = [zflat[j * p.n:(j + 1) * p.n] for j in range(p.l)]
    ahat = mldsa.expand_a(rho, p)
    zhat = [ntt(poly, p.q) for poly in zvec]
    want = []
    for i in range(p.k):
        acc = [0] * p.n
        for j in range(p.l):
            acc = poly_add(acc, ntt_mul(ahat[i][j], zhat[j], p.q), p.q)
        want.extend(intt(acc, p.q))
    got = [sum(int(M[r, c]) * zflat[c] for c in range(M.shape[1])) % p.q
           for r in range(M.shape[0])]
    if got != want:
        raise AssertionError("coefficient matrix mismatch")


def parser_encodable(z: int, p) -> bool:
    raw = p.gamma1 - z
    if not (-(1 << 20) <= raw < (1 << 20)):
        return False
    masked = raw & ((1 << p.gamma1.bit_length()) - 1)
    return abs(p.gamma1 - masked) < p.gamma1 - p.beta


def pack_actual(poly: list[int], p) -> str:
    acc = 0
    for i, z in enumerate(poly):
        raw = p.gamma1 - z
        if not (-(1 << 20) <= raw < (1 << 20)):
            raise ValueError("actual z outside signed-21 encoding")
        acc |= (raw & 0x1FFFFF) << (21 * i)
    return acc.to_bytes((21 * p.n + 7) // 8, "little").hex()


def make_instance(args):
    base = MLDSA_CHALLENGE
    if args.real:
        if args.n != base.n:
            raise ValueError("--real requires --n 128")
        profile = json.loads((HANDOUT / "premium_acc_public.json").read_text())
        return base, profile["dsa_pk"], args.message.encode()

    n = args.n
    if n > base.n or n & (n - 1):
        raise ValueError("control n must be a power of two <= 128")
    p = replace(base, n=n, tau=min(base.tau, max(1, n - 1)))
    seed = hashlib.sha256(f"fresh_56sol_1800 SCIP control n={n}".encode()).digest()
    pk, _ = mldsa.keygen(seed, p)
    return p, pk, args.message.encode()


def solve(args) -> int:
    p, pk, msg = make_instance(args)
    rho = bytes.fromhex(pk["rho"])
    M = coefficient_matrix(rho, p)
    validate_matrix(M, rho, p)
    rows, cols = M.shape
    w1 = [[0] * p.n for _ in range(p.k)]
    c_tilde, b = ring_target(pk, msg, w1, p)

    # Deliberately stay slightly inside the exact extrema.  The periodic
    # low-18 parser holes are checked exactly after solving and can be added as
    # disjunctions only if SCIP actually reaches this point.
    zlo, zhi = args.zlo, args.zhi
    elo, ehi = -args.residual, args.residual

    model = Model(f"unwrapped_box_n{p.n}")
    model.hideOutput(not args.verbose)
    model.setRealParam("limits/time", float(args.time_limit))
    model.setIntParam("parallel/maxnthreads", args.threads)
    model.setRealParam("numerics/feastol", 1e-9)
    model.setRealParam("numerics/dualfeastol", 1e-9)
    model.setIntParam("display/verblevel", 4 if args.verbose else 0)
    # Feasibility, not optimization.  Frequent feasible-solution heuristics are
    # more useful here than proving anything about the huge solution set.
    model.setIntParam("heuristics/rins/freq", 10)
    model.setIntParam("heuristics/undercover/freq", 10)

    zvars = [model.addVar(vtype="INTEGER", lb=zlo, ub=zhi, name=f"z{i}")
             for i in range(cols)]
    kvars = []
    constraints = []
    for r in range(rows):
        coeff = [int(M[r, c]) for c in range(cols)]
        act_lo = sum(a * (zlo if a >= 0 else zhi) for a in coeff)
        act_hi = sum(a * (zhi if a >= 0 else zlo) for a in coeff)
        # Need act - q*k - b in [elo,ehi].
        klo = ceildiv(act_lo - int(b[r]) - ehi, p.q)
        khi = (act_hi - int(b[r]) - elo) // p.q
        kv = model.addVar(vtype="INTEGER", lb=klo, ub=khi, name=f"k{r}")
        kvars.append(kv)
        expr = quicksum(coeff[c] * zvars[c] for c in range(cols)) - p.q * kv - int(b[r])
        constraints.append(model.addCons(expr >= elo, name=f"lo{r}"))
        constraints.append(model.addCons(expr <= ehi, name=f"hi{r}"))

    model.setObjective(0.0, "minimize")
    print(json.dumps({
        "event": "model", "n": p.n, "rows": rows, "cols": cols,
        "vars": model.getNVars(), "constraints": model.getNConss(),
        "z_bounds": [zlo, zhi], "residual": args.residual,
        "threads": args.threads, "time_limit": args.time_limit,
    }), flush=True)
    started = time.time()
    model.optimize()
    elapsed = time.time() - started
    status = str(model.getStatus())
    print(json.dumps({
        "event": "solve", "status": status, "elapsed": round(elapsed, 3),
        "nodes": model.getNNodes(), "solutions": model.getNSols(),
        "gap": model.getGap() if model.getNSols() else None,
    }), flush=True)
    sol = model.getBestSol()
    if sol is None:
        return 2

    z = [int(round(model.getSolVal(sol, v))) for v in zvars]
    kvals = [int(round(model.getSolVal(sol, v))) for v in kvars]
    residuals = [sum(int(M[r, c]) * z[c] for c in range(cols))
                 - p.q * kvals[r] - int(b[r]) for r in range(rows)]
    enc = [parser_encodable(v, p) for v in z]
    print(json.dumps({
        "event": "candidate", "z_min": min(z), "z_max": max(z),
        "encodable": sum(enc), "slots": len(enc),
        "r_min": min(residuals), "r_max": max(residuals),
        "max_abs_r": max(map(abs, residuals)),
        "highbits_zero": sum(mldsa.high_bits(x % p.q, p.alpha, p.q) == 0 for x in residuals),
    }), flush=True)
    if not all(enc):
        return 3

    sig = {
        "c_tilde": c_tilde.hex(),
        "z": [pack_actual(z[j * p.n:(j + 1) * p.n], p) for j in range(p.l)],
        "h": [[0] * p.n for _ in range(p.k)],
    }
    verdict = mldsa.verify(pk, msg, sig, p)
    print(json.dumps({"event": "verify", "verdict": bool(verdict)}), flush=True)
    if verdict and args.output:
        out = Path(args.output)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(out, flags, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"message": msg.decode(), "signature": sig}, f)
            f.write("\n")
    return 0 if verdict else 4


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--real", action="store_true")
    ap.add_argument("--n", type=int, default=16)
    ap.add_argument("--message", default="fresh_56sol_1800_offline_control")
    ap.add_argument("--zlo", type=int, default=-900_000)
    ap.add_argument("--zhi", type=int, default=1_100_000)
    ap.add_argument("--residual", type=int, default=250_000)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--time-limit", type=int, default=300)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--output")
    return solve(ap.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
```

Searches alternate commitment buckets with CP-SAT to produce a locally valid forgery.

```python
#!/usr/bin/env python3
"""Offline alternative: preselect arbitrary commitment buckets, then CP-SAT.

This file is a fork of fresh_56sol_1800/hybrid_cpsat_forge.py. It does not
touch the active worker, basis, nonce, or service. The exact generalized
high-bits bands are checked against organizer signing controls in audit.py.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path

from fpylll import FPLLL, GSO, IntegerMatrix
from ortools.sat.python import cp_model


HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / "fresh_56sol_1800"
HANDOUT = ORIGINAL / "handout" / "unWrapped"
sys.path.insert(0, str(HANDOUT))
sys.path.insert(0, str(ORIGINAL))

from crypto import mldsa  # noqa: E402
from crypto.params import MLDSA_CHALLENGE as P  # noqa: E402

from scip_box_forge import pack_actual, parser_encodable, ring_target  # noqa: E402


Q = P.q
NCOORD = P.l * P.n
DIM = (P.l + P.k) * P.n
LEFT_SCALE = 2
RIGHT_SCALE = 5
MOD_LEFT = LEFT_SCALE * Q
MOD_RIGHT = RIGHT_SCALE * Q


def center_mod(x: int, modulus: int) -> int:
    x %= modulus
    return x - modulus if x > modulus // 2 else x


def ceildiv(a: int, b: int) -> int:
    return -((-a) // b)


def periodic_intervals(base_intervals, lo: int, hi: int, modulus: int):
    """Intersect periodic copies of closed intervals with [lo, hi]."""
    out = []
    for a, b in base_intervals:
        for k in range(ceildiv(lo - b, modulus), (hi - a) // modulus + 1):
            left = max(lo, a + k * modulus)
            right = min(hi, b + k * modulus)
            if left <= right:
                out.append((left, right))
    out.sort()
    return out


def load_basis(path: Path):
    snap = json.load(gzip.open(path, "rt"))
    rows = snap["basis"]
    if len(rows) != DIM or any(len(row) != DIM for row in rows):
        raise ValueError("wrong basis shape")
    if any(x % LEFT_SCALE for row in rows for x in row[:NCOORD]):
        raise ValueError("left block is not divisible by two")
    if any(x % RIGHT_SCALE for row in rows for x in row[NCOORD:]):
        raise ValueError("right block is not divisible by five")
    return snap, rows


def load_pk():
    profile = json.loads((HANDOUT / "premium_acc_public.json").read_text())
    return profile["dsa_pk"]


def reconstruct(rows, coeffs):
    out = [0] * DIM
    for i, c in enumerate(coeffs):
        if c:
            row = rows[i]
            for j in range(DIM):
                out[j] += int(c) * row[j]
    return out


def actual_z_from_vector(vec):
    return [center_mod(vec[i] // LEFT_SCALE, Q) for i in range(NCOORD)]


def residuals_from_vector(vec, target_poly):
    b = sum(target_poly, [])
    return [center_mod(vec[NCOORD + j] // RIGHT_SCALE - b[j], Q)
            for j in range(NCOORD)]


def choose_w1(index: int):
    if index == 0:
        return [[0] * P.n for _ in range(P.k)]
    raw = hashlib.shake_256(b"cp audit target" + index.to_bytes(4, "little")).digest(128)
    nib = [(x >> shift) & 15 for x in raw for shift in (0, 4)]
    return [nib[:P.n], nib[P.n:]]


def candidate_grade(z, residuals, wflat):
    enc = sum(parser_encodable(x, P) for x in z)
    exact = hintable = unreachable = 0
    for r, wanted in zip(residuals, wflat):
        rp = r % Q
        if mldsa.high_bits(rp, P.alpha, Q) == wanted:
            exact += 1
        elif mldsa.use_hint(1, rp, P.alpha, Q) == wanted:
            hintable += 1
        else:
            unreachable += 1
    penalty = NCOORD - enc + unreachable + max(0, hintable - P.omega)
    return penalty, enc, exact, hintable, unreachable


def candidate_repair_metrics(z, residuals, wflat):
    """Exact distance from a Babai point to its currently violated bands.

    Distances are measured in the integer-scaled lattice coordinates: left
    parser repairs cost 2 per coefficient unit and right bucket repairs cost 5.
    If hints exceed omega, the cheapest outer-only coordinates are the ones
    that would need to enter their exact bands.
    """
    def interval_distance(value, lo, hi):
        if value < lo:
            return lo - value
        if value > hi:
            return value - hi
        return 0

    z_bands = [
        (P.gamma1 - (lift * (1 << 18) + 262065),
         P.gamma1 - (lift * (1 << 18) + 79))
        for lift in range(-4, 4)
    ]
    z_distances = [
        min(interval_distance(value, lo, hi) for lo, hi in z_bands)
        for value in z
    ]
    hint_to_exact = []
    unreachable_to_outer = []
    for residual, wanted in zip(residuals, wflat):
        offset = center_mod(residual - P.alpha * wanted, Q)
        exact_distance = interval_distance(
            offset, -P.gamma2 + int(wanted != 0), P.gamma2)
        outer_distance = interval_distance(
            offset, -P.alpha + int(wanted != 0),
            P.alpha + int(wanted == 15))
        if exact_distance == 0:
            continue
        if outer_distance == 0:
            hint_to_exact.append(exact_distance)
        else:
            unreachable_to_outer.append(outer_distance)
    excess = max(0, len(hint_to_exact) - P.omega)
    chosen_hint_repairs = sorted(hint_to_exact)[:excess]
    scaled = ([LEFT_SCALE * d for d in z_distances if d]
              + [RIGHT_SCALE * d for d in unreachable_to_outer]
              + [RIGHT_SCALE * d for d in chosen_hint_repairs])
    l2_sq = sum(d * d for d in scaled)
    return {
        "repair_l1": sum(scaled),
        "repair_l2_sq": l2_sq,
        "repair_l2": round(math.sqrt(l2_sq), 3),
        "repair_max": max(scaled, default=0),
        "z_bad_distances": sorted(d for d in z_distances if d),
        "unreachable_outer_distances": sorted(unreachable_to_outer),
        "chosen_hint_exact_distances": chosen_hint_repairs,
    }


def report_candidate(label, z, residuals, wflat):
    enc = [parser_encodable(x, P) for x in z]
    exact = sum(mldsa.high_bits(r % Q, P.alpha, Q) == wanted
                for r, wanted in zip(residuals, wflat))
    hintable = sum(
        mldsa.high_bits(r % Q, P.alpha, Q) != wanted
        and mldsa.use_hint(1, r % Q, P.alpha, Q) == wanted
        for r, wanted in zip(residuals, wflat)
    )
    reachable = sum(
        mldsa.high_bits(r % Q, P.alpha, Q) == wanted
        or mldsa.use_hint(1, r % Q, P.alpha, Q) == wanted
        for r, wanted in zip(residuals, wflat)
    )
    rep = {
        "event": label,
        "z_min": min(z), "z_max": max(z),
        "encodable": sum(enc), "slots": len(enc),
        "max_abs_residual": max(map(abs, residuals)),
        "exact": exact, "hintable": hintable, "reachable": reachable,
    }
    print(json.dumps(rep, sort_keys=True), flush=True)
    return all(enc), exact, hintable, reachable


def make_signature(pk, msg, c_tilde, z, residuals, wflat):
    hflat = []
    for r, wanted in zip(residuals, wflat):
        rp = r % Q
        if mldsa.high_bits(rp, P.alpha, Q) == wanted:
            hflat.append(0)
        elif mldsa.use_hint(1, rp, P.alpha, Q) == wanted:
            hflat.append(1)
        else:
            return None
    if sum(hflat) > P.omega or not all(parser_encodable(x, P) for x in z):
        return None
    sig = {
        "c_tilde": c_tilde.hex(),
        "z": [pack_actual(z[j * P.n:(j + 1) * P.n], P) for j in range(P.l)],
        "h": [hflat[i * P.n:(i + 1) * P.n] for i in range(P.k)],
    }
    return sig if mldsa.verify(pk, msg, sig, P) else None


def solve(args):
    if args.soft_grade and (args.direct_domains or args.hint_equality
                            or args.sparse_objective):
        raise ValueError("--soft-grade is incompatible with direct domains, "
                         "hint equality, and the sparsity objective")
    basis_path = Path(args.basis)
    snap, rows = load_basis(basis_path)
    pk = load_pk()
    msg = args.message.encode()
    B = IntegerMatrix.from_matrix(rows)
    FPLLL.set_precision(256)
    gso = GSO.Mat(B, float_type="mpfr")
    if not gso.update_gso():
        raise RuntimeError("GSO failed")
    started = time.time()
    grade_selection = None
    margin_selection = None
    if args.selected_index is not None and not 0 <= args.selected_index < 2**32:
        raise ValueError("selected index must fit in an unsigned 32-bit word")
    if not 0 <= args.target_start < 2**32:
        raise ValueError("target start must fit in an unsigned 32-bit word")
    if not 1 <= args.target_count <= 2**32 - args.target_start:
        raise ValueError("target range must be nonempty and fit in unsigned 32 bits")
    indices = ([args.selected_index] if args.selected_index is not None
               else range(args.target_start, args.target_start + args.target_count))
    for index in indices:
        w1 = choose_w1(index)
        wflat = sum(w1, [])
        c_tilde, bflat = ring_target(pk, msg, w1, P)
        centers = [(b + P.alpha * w) % Q for b, w in zip(bflat, wflat)]
        target = ([LEFT_SCALE * (P.gamma1 + args.zshift)] * NCOORD
                  + [RIGHT_SCALE * x for x in centers])
        vec = reconstruct(rows, list(gso.babai(target)))
        z = actual_z_from_vector(vec)
        residuals = [center_mod(vec[NCOORD + j] // RIGHT_SCALE - bflat[j], Q)
                     for j in range(NCOORD)]
        grade = candidate_grade(z, residuals, wflat)
        repair = candidate_repair_metrics(z, residuals, wflat)
        grade_key = (grade[0], grade[4], -grade[1], index)
        margin_key = (repair["repair_l2_sq"], repair["repair_max"],
                      repair["repair_l1"], grade[0], index)
        record = (index, wflat, c_tilde, bflat, vec, grade, repair)
        if grade_selection is None or grade_key < grade_selection[0]:
            grade_selection = (grade_key, record)
        if margin_selection is None or margin_key < margin_selection[0]:
            margin_selection = (margin_key, record)
    selection = (margin_selection if args.selection_mode == "margin"
                 else grade_selection)
    (selected_index, wflat, c_tilde, bflat, base_vec, grade,
     selected_repair) = selection[1]
    grade_best = grade_selection[1]
    margin_best = margin_selection[1]
    bpoly = [bflat[i * P.n:(i + 1) * P.n] for i in range(P.k)]
    abs_col_sums = [sum(abs(rows[i][j]) for i in range(DIM)) for j in range(DIM)]
    z_wrap_bounds = []
    r_wrap_bounds = []
    for j in range(NCOORD):
        zmin = (base_vec[j] - args.radius * abs_col_sums[j]) // LEFT_SCALE
        zmax = (base_vec[j] + args.radius * abs_col_sums[j]) // LEFT_SCALE
        z_wrap_bounds.append((ceildiv(zmin - args.zhi, Q), (zmax - args.zlo) // Q))
        rmin = (base_vec[NCOORD + j] - args.radius * abs_col_sums[NCOORD + j]) // RIGHT_SCALE
        rmax = (base_vec[NCOORD + j] + args.radius * abs_col_sums[NCOORD + j]) // RIGHT_SCALE
        wanted = wflat[j]
        band_min = -P.alpha + int(wanted != 0)
        band_max = P.alpha + int(wanted == 15)
        target_b = bflat[j] + P.alpha * wanted
        r_wrap_bounds.append((ceildiv(rmin - target_b - band_max, Q),
                              (rmax - target_b - band_min) // Q))
    max_kz = max(max(abs(lo), abs(hi)) for lo, hi in z_wrap_bounds)
    max_kr = max(max(abs(lo), abs(hi)) for lo, hi in r_wrap_bounds)
    print(json.dumps({
        "event": "loaded", "tour": snap.get("tour"),
        "float_type": snap.get("float_type"),
        "basis_sha256": hashlib.sha256(basis_path.read_bytes()).hexdigest(),
        "preselect_sec": round(time.time() - started, 3),
        "target_count": len(indices),
        "selected_index": selected_index, "selected_grade": grade,
        "selected_repair": selected_repair,
        "selection_mode": args.selection_mode,
        "grade_best": {"index": grade_best[0], "grade": grade_best[5],
                       "repair": grade_best[6]},
        "margin_best": {"index": margin_best[0], "grade": margin_best[5],
                        "repair": margin_best[6]},
        "max_required_wrap_bound_z": max_kz,
        "max_required_wrap_bound_r": max_kr,
        "delta_radius": args.radius,
    }, sort_keys=True), flush=True)
    base_z = actual_z_from_vector(base_vec)
    base_r = residuals_from_vector(base_vec, bpoly)
    report_candidate("babai", base_z, base_r, wflat)
    sig = make_signature(pk, msg, c_tilde, base_z, base_r, wflat)
    if sig is not None:
        return save_result(args, sig, "babai", [])
    if args.preselect_only:
        return 0

    model = cp_model.CpModel()
    delta = [model.new_int_var(-args.radius, args.radius, f"d{i}") for i in range(DIM)]
    if args.soft_grade:
        for dv in delta:
            model.add_hint(dv, 0)
    zvars = []
    hintvars = []
    bad_zvars = []
    bad_rvars = []

    if args.direct_domains:
        # Divide out the public lattice scales and constrain each dense linear
        # expression directly to the exact periodic verifier domains.  This is
        # equivalent to the auxiliary z/kz/lift formulation, but leaves only
        # the 512 ternary corrections and 256 hint bits.
        z_bands = [
            (P.gamma1 - (lift * (1 << 18) + 262065),
             P.gamma1 - (lift * (1 << 18) + 79))
            for lift in range(-4, 4)
        ]
        for j in range(NCOORD):
            base = base_vec[j] // LEFT_SCALE
            coeffs = [rows[i][j] // LEFT_SCALE for i in range(DIM)]
            envelope = args.radius * sum(map(abs, coeffs))
            lo, hi = base - envelope, base + envelope
            domain = cp_model.Domain.from_intervals(
                periodic_intervals(z_bands, lo, hi, Q))
            expr = base + sum(coeffs[i] * delta[i] for i in range(DIM))
            model.add_linear_expression_in_domain(expr, domain)
    else:
        # Exact packed-z condition.  The lattice vector may be shifted by q in
        # a left coordinate without changing its verifier arithmetic, hence kz.
        for j in range(NCOORD):
            if args.soft_grade:
                model_zlo, model_zhi = -(Q // 2), Q // 2
                base = base_vec[j] // LEFT_SCALE
                envelope = args.radius * sum(
                    abs(rows[i][j] // LEFT_SCALE) for i in range(DIM))
                wraps = (ceildiv(base - envelope - model_zhi, Q),
                         (base + envelope - model_zlo) // Q)
            else:
                model_zlo, model_zhi = args.zlo, args.zhi
                wraps = z_wrap_bounds[j]
            zv = model.new_int_var(model_zlo, model_zhi, f"z{j}")
            kz = model.new_int_var(*wraps, f"kz{j}")
            lift = model.new_int_var(-4, 3, f"lift{j}")
            expr = base_vec[j] + sum(rows[i][j] * delta[i] for i in range(DIM))
            model.add(expr == LEFT_SCALE * zv + MOD_LEFT * kz)
            # signed raw = gamma1-z = lift*2^18 + residue, with the exact
            # accepted residue interval [79,262065].
            raw_residue = P.gamma1 - zv - (1 << 18) * lift
            lower = model.add(raw_residue >= 79)
            upper = model.add(raw_residue <= 262065)
            if args.soft_grade:
                bad = model.new_bool_var(f"badz{j}")
                lower.only_enforce_if(bad.Not())
                upper.only_enforce_if(bad.Not())
                bad_zvars.append(bad)
                model.add_hint(bad, int(not parser_encodable(base_z[j], P)))
                model.add_hint(zv, base_z[j])
                model.add_hint(kz, (base_vec[j] // LEFT_SCALE - base_z[j]) // Q)
                raw = P.gamma1 - base_z[j]
                hinted_lift = next(
                    (lift_value for lift_value in range(-4, 4)
                     if 79 <= raw - (1 << 18) * lift_value <= 262065),
                    0)
                model.add_hint(lift, hinted_lift)
            zvars.append(zv)

    # Exact high-bits bands for any committed bucket w. Bucket zero has a
    # one-unit lower-side exception and bucket 15 a one-unit outer upper-side
    # exception, both caused by decompose(q-1)'s special case.
    if args.direct_domains:
        for j in range(NCOORD):
            wanted = wflat[j]
            hv = model.new_bool_var(f"h{j}")
            base = (base_vec[NCOORD + j] // RIGHT_SCALE
                    - bflat[j] - P.alpha * wanted)
            coeffs = [rows[i][NCOORD + j] // RIGHT_SCALE for i in range(DIM)]
            envelope = args.radius * sum(map(abs, coeffs))
            lo, hi = base - envelope, base + envelope
            exact_bands = [(-P.gamma2 + int(wanted != 0), P.gamma2)]
            reach_bands = [(-P.alpha + int(wanted != 0),
                            P.alpha + int(wanted == 15))]
            exact = periodic_intervals(exact_bands, lo, hi, Q)
            reachable = periodic_intervals(reach_bands, lo, hi, Q)
            # A shift larger than the full expression range makes the h=0 and
            # h=1 domain copies disjoint, encoding the conditional union with
            # one dense constraint rather than two enforced copies.
            shift = hi - lo + 1
            domain = cp_model.Domain.from_intervals(
                exact + [(a + shift, b + shift) for a, b in reachable])
            expr = (base + sum(coeffs[i] * delta[i] for i in range(DIM))
                    + shift * hv)
            model.add_linear_expression_in_domain(expr, domain)
            hintvars.append(hv)
    else:
        inner = RIGHT_SCALE * P.gamma2
        outer_extra = inner
        for j in range(NCOORD):
            wanted = wflat[j]
            kr = model.new_int_var(*r_wrap_bounds[j], f"kr{j}")
            hv = model.new_bool_var(f"h{j}")
            expr = (base_vec[NCOORD + j]
                    + sum(rows[i][NCOORD + j] * delta[i] for i in range(DIM))
                    - RIGHT_SCALE * (bflat[j] + P.alpha * wanted)
                    - MOD_RIGHT * kr)
            upper = model.add(expr <= inner + outer_extra * hv
                              + RIGHT_SCALE * int(wanted == 15) * hv)
            lower = model.add(expr >= -inner - outer_extra * hv
                              + RIGHT_SCALE * int(wanted != 0))
            rp = base_r[j] % Q
            exact = mldsa.high_bits(rp, P.alpha, Q) == wanted
            hintable = (not exact
                        and mldsa.use_hint(1, rp, P.alpha, Q) == wanted)
            if args.soft_grade:
                bad = model.new_bool_var(f"badr{j}")
                upper.only_enforce_if(bad.Not())
                lower.only_enforce_if(bad.Not())
                model.add(hv + bad <= 1)
                bad_rvars.append(bad)
                model.add_hint(bad, int(not exact and not hintable))
                model.add_hint(hv, int(hintable))
                unwrapped = (base_vec[NCOORD + j] // RIGHT_SCALE
                             - bflat[j] - P.alpha * wanted)
                centered_offset = center_mod(unwrapped, Q)
                hinted_kr = (unwrapped - centered_offset) // Q
                hinted_kr = min(max(hinted_kr, r_wrap_bounds[j][0]),
                                r_wrap_bounds[j][1])
                model.add_hint(kr, hinted_kr)
            hintvars.append(hv)
    if args.soft_grade:
        hint_excess = model.new_int_var(0, NCOORD, "hint_excess")
        model.add(hint_excess >= sum(hintvars) - P.omega)
        model.add_hint(hint_excess, max(0, grade[3] - P.omega))
        model.minimize(sum(bad_zvars) + sum(bad_rvars) + hint_excess)
    elif args.hint_equality:
        model.add(sum(hintvars) == P.omega)
    else:
        model.add(sum(hintvars) <= P.omega)

    # Stop at the first feasible point. A sparsity objective is optional;
    # it can guide search but may continue after a usable signature is found.
    if args.sparse_objective:
        abs_delta = []
        for i, dv in enumerate(delta):
            av = model.new_int_var(0, args.radius, f"ad{i}")
            model.add_abs_equality(av, dv)
            abs_delta.append(av)
        model.minimize(sum(abs_delta))

    solver = cp_model.CpSolver()
    if args.time_limit > 0:
        solver.parameters.max_time_in_seconds = float(args.time_limit)
    if args.deterministic_limit > 0:
        solver.parameters.max_deterministic_time = float(args.deterministic_limit)
    solver.parameters.num_search_workers = args.workers
    solver.parameters.log_search_progress = args.verbose
    solver.parameters.cp_model_presolve = True
    solver.parameters.linearization_level = 2
    solver.parameters.random_seed = args.seed
    solver.parameters.randomize_search = True
    solver.parameters.symmetry_level = 2
    solver.parameters.stop_after_presolve = args.presolve_only
    print(json.dumps({
        "event": "cp_start", "vars": len(model.proto.variables),
        "constraints": len(model.proto.constraints), "workers": args.workers,
        "time_limit": args.time_limit, "soft_grade": args.soft_grade,
    }), flush=True)
    if args.model_only:
        return 0
    status = solver.solve(model)
    print(json.dumps({
        "event": "cp_done", "status": solver.status_name(status),
        "wall_time": round(solver.wall_time, 3),
        "branches": solver.num_branches, "conflicts": solver.num_conflicts,
        "objective": solver.objective_value if status in (cp_model.FEASIBLE, cp_model.OPTIMAL) else None,
        "bound": solver.best_objective_bound,
    }, sort_keys=True), flush=True)
    if status not in (cp_model.FEASIBLE, cp_model.OPTIMAL):
        return 2

    dsol = [solver.value(x) for x in delta]
    vec = [base_vec[j] + sum(rows[i][j] * dsol[i] for i in range(DIM))
           for j in range(DIM)]
    z = ([solver.value(x) for x in zvars]
         if zvars else actual_z_from_vector(vec))
    # Recompute residuals from the actual z through the organizer arithmetic,
    # not from CP-SAT's chosen quotient representatives.
    zpolys = [z[i * P.n:(i + 1) * P.n] for i in range(P.l)]
    ahat = mldsa.expand_a(bytes.fromhex(pk["rho"]), P)
    from crypto.ntt import ntt, intt, ntt_mul, poly_add
    zhat = [ntt([x % Q for x in poly], Q) for poly in zpolys]
    residuals = []
    for i in range(P.k):
        acc = [0] * P.n
        for j in range(P.l):
            acc = poly_add(acc, ntt_mul(ahat[i][j], zhat[j], Q), Q)
        az = intt(acc, Q)
        residuals.extend(center_mod(az[j] - bpoly[i][j], Q) for j in range(P.n))
    report_candidate("cp_candidate", z, residuals, wflat)
    solved_grade = candidate_grade(z, residuals, wflat)
    if args.soft_grade:
        print(json.dumps({"event": "soft_grade_check",
                          "modeled": round(solver.objective_value),
                          "recomputed": solved_grade[0]}), flush=True)
        if round(solver.objective_value) != solved_grade[0]:
            raise AssertionError("soft objective disagrees with exact grade")
        if solved_grade[0] != 0:
            return 2
    sig = make_signature(pk, msg, c_tilde, z, residuals, wflat)
    if sig is None:
        print(json.dumps({"event": "verify", "verdict": False}), flush=True)
        return 3
    print(json.dumps({"event": "verify", "verdict": True}), flush=True)
    return save_result(args, sig, "cp_sat", dsol)


def save_result(args, sig, method, delta):
    if args.output:
        path = Path(args.output)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"message": args.message, "method": method,
                       "delta": delta, "signature": sig}, f)
            f.write("\n")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--basis", default=str(ORIGINAL / "forward_latest_snapshot.json.gz"))
    ap.add_argument("--message", default="fresh_56sol_1800_hybrid_offline_control")
    ap.add_argument("--zshift", type=int, default=65536)
    ap.add_argument("--zlo", type=int, default=-917425)
    ap.add_argument("--zhi", type=int, default=1179569)
    ap.add_argument("--radius", type=int, default=1)
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--time-limit", type=int, default=0,
                    help="seconds; zero leaves CP-SAT uncapped")
    ap.add_argument("--deterministic-limit", type=float, default=0,
                    help="deterministic diagnostic budget; zero leaves it uncapped")
    ap.add_argument("--seed", type=int, default=561800)
    ap.add_argument("--target-count", type=int, default=128)
    ap.add_argument("--target-start", type=int, default=0)
    ap.add_argument("--selected-index", type=int,
                    help="reuse an index from a completed preselection for this exact basis and message")
    ap.add_argument("--selection-mode", choices=("grade", "margin"),
                    default="grade",
                    help="choose the binary-grade or repair-margin winner")
    ap.add_argument("--preselect-only", action="store_true")
    ap.add_argument("--model-only", action="store_true")
    ap.add_argument("--presolve-only", action="store_true",
                    help="run CP-SAT presolve and stop before search")
    ap.add_argument("--sparse-objective", action="store_true")
    ap.add_argument("--hint-equality", action="store_true",
                    help="satisfiability-equivalent exact-40 hint encoding")
    ap.add_argument("--direct-domains", action="store_true",
                    help="eliminate quotient/packing auxiliaries with exact periodic domains")
    ap.add_argument("--soft-grade", action="store_true",
                    help="minimize exact parser/output/hint penalty; zero is a forgery")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--output")
    return solve(ap.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
```

Decapsulates the returned KEM material and authenticates the wrapped response offline.

```python
#!/usr/bin/env python3
"""Authenticate, decapsulate, unwrap, and decrypt a saved key response offline."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
HANDOUT = HERE / "handout" / "unWrapped"
sys.path.insert(0, str(HANDOUT))
from crypto import kdf, mlkem  # noqa: E402
from crypto.params import MLKEM_CHALLENGE  # noqa: E402


def read_nonce(path: Path) -> str:
    value = json.loads(path.read_text())
    if isinstance(value, dict):
        value = value.get("nonce")
    if not isinstance(value, str):
        raise ValueError("nonce file has no nonce")
    return value


def write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--response", required=True)
    ap.add_argument("--nonce-file", required=True)
    ap.add_argument("--kem-secret", default=str(HERE.parent / "fable_kem_candidate.secret"))
    ap.add_argument("--segments", default=str(HERE.parent / "evidence"))
    ap.add_argument("--output-dir", required=True)
    args = ap.parse_args()

    response = json.loads(Path(args.response).read_text())
    nonce = read_nonce(Path(args.nonce_file))
    if response.get("nonce") != nonce:
        raise ValueError("response nonce does not match the one signed")
    if response.get("num_segments") != 3:
        raise ValueError("unexpected segment count")

    profile = json.loads((HANDOUT / "premium_acc_public.json").read_text())
    pk = profile["kem_pk"]
    candidate = json.loads(Path(args.kem_secret).read_text())
    if not isinstance(candidate.get("s"), list):
        raise ValueError("KEM candidate lacks s")
    pk_bytes = mlkem._serialize_pk(bytes.fromhex(pk["rho"]), pk["t"], MLKEM_CHALLENGE)
    sk = {
        "s": candidate["s"],
        "pk": pk,
        "pk_hash": mlkem._sha3_256(pk_bytes).hex(),
        # Irrelevant for a valid ciphertext; FO re-encryption must match.
        "z": "00" * MLKEM_CHALLENGE.msg_bytes,
    }
    ct = response["kem_ciphertext"]
    shared = mlkem.decaps(sk, ct, MLKEM_CHALLENGE)
    keys = kdf.unwrap_segment_keys(
        bytes.fromhex(response["wrapped_keys"]),
        bytes.fromhex(response["gcm_tag"]),
        response["num_segments"], shared, pk, nonce, ct, MLKEM_CHALLENGE,
    )
    # Reaching here proves the recovered shared secret through the AES-GCM tag.
    if len(keys) != 3 or any(len(x) != 16 for x in keys):
        raise ValueError("unexpected unwrapped key bundle")

    outdir = Path(args.output_dir)
    outdir.mkdir(mode=0o700, parents=False, exist_ok=False)
    combined = bytearray()
    for idx, key in enumerate(keys):
        encrypted = (Path(args.segments) / f"segment_{idx:03d}.ts").read_bytes()
        plain = kdf.decrypt_segment(encrypted, key, kdf.derive_segment_iv(idx))
        if not plain or len(plain) % 188 or any(plain[pos] != 0x47 for pos in range(0, len(plain), 188)):
            raise ValueError(f"segment {idx} failed MPEG-TS packet checks")
        write_private(outdir / f"decrypted_{idx:03d}.ts", plain)
        combined.extend(plain)
    write_private(outdir / "premium.ts", bytes(combined))

    matches = sorted(set(re.findall(rb"(?i)(?:flag|bctf|backdoorctf)\{[^\r\n\x00}]{1,160}\}", combined)))
    if matches:
        write_private(outdir / "embedded_flag_candidates.secret.txt", b"\n".join(matches) + b"\n")
    digest = hashlib.sha256(combined).hexdigest()
    print(json.dumps({"event": "decrypt_ok", "gcm_authenticated": True,
                      "mpeg_ts_segments": 3, "combined_bytes": len(combined),
                      "combined_sha256": digest,
                      "embedded_flag_candidate_count": len(matches)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

**Flag:** `flag{y0ur_70p_0.001_s747_15_br34k1n6_p057_qu4n7um_cryp70}`
