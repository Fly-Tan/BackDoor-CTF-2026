# Writeup — Chainvote (Crypto, 239 pts)

> **Second writeup in this folder:** [krauq.md](krauq.md) — community writeup for the same challenge, imported from [ctf.krauq.com](https://ctf.krauq.com/backdoorctf-2026) (with local-run notes for the recreation).

- Challenge ID: 18 · <https://backdoor.infoseciitr.in/challenges/18>
- Author: `jrke`
- Solved by team **I love Jo Ann** — 2026-12-20 04:01:05 UTC
- Status: **SOLVED**

## Flag

```
flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}
```

This literal value was captured from the live service (`nc 136.71.32.116 6003`)
by running the end-to-end solver below against a fresh session on 2026-12-20.
The CTFd API still does not expose submitted flags on non-admin endpoints, so for
the other solved challenges recover their literal values from your own submission
history (Challenge → Submissions tab).

> A ready-to-run solver is shipped at
> [`../recreate/solve/exploit.py`](../recreate/solve/exploit.py). It connects,
> recovers `d` and all three voter keys, votes unanimously, breaks the Guardian
> with LLL, forges the release signature, and prints the flag. It works against
> both the live service and the local recreation. Requires `pip3 install fpylll
> cysignals`.

## Source

The handout ships `chall.py` — the exact server code. Key structures:

- **secp256k1** EC params (`P`, `N`, `G`).
- `genRSA()`: `getRandom()` returns `(g, k)` with `pow(digitsum(g)+k, k) == g`,
  i.e. `g = b^k` where `b = digitsum(g) + k`. Then `p = nextprime(g1)`,
  `q = nextprime(g2)`, `d = e^-1 mod (p-1)(q-1)`, `e = 65537`. The RSA modulus
  `n` is never used or printed; the private exponent `d` is used **only** as a
  domain separator: `r = H(d, user.x, height)`.
- `User.castVote(choice)` returns `(x*vote, y*vote)` where `vote = [0,1]` — a
  "no" vote is the point-at-infinity encoded as `(0,0)`, a "yes" vote is the actual
  public key `(x,y)`.
- `Chain.submit` stores a Schnorr-like signature: `R = r*G`,
  `e = H(R, pk, proposal, ballot)`, `s = (r + e*sk) mod N`. The chain never
  verifies `s` at submit time; it only records it.
- `tally(chain, users, proposal)` counts each voter **at most once** whose ballot
  is not `(0,0)`, weighting by stake. Proposal 2 needs unanimous stake: total 50
  (alice 20 + bob 20 + carol 10 + you 0).
- `Guardian`: secret `_x`, public `pk = _x*G`. `checkpoint(head)` produces biased
  Schnorr signatures `s_i = k_i + e_i*_x mod N` with `k_i < 2^250`
  (`NONCE_BIAS_BITS = 6`), max 128 checkpoints. `verify(order, R, s)` checks
  `s*G == R + e*pk` with `e = H("release", R, pk, order)`.

At startup you are given **your own private key** (`keys['you']`), the registrar
`e`, the guardian `pk`, the `order`, and your stake is 0.

## Vulnerability chain

Three weaknesses combine. Both the ledger and the guardian are exploitable.

### 1. Recover the RSA private exponent `d` from the self-descriptive power

`genRSA()` only accepts `g, k` with `g = (digitsum(g)+k)^k`. Writing `b =
digitsum(g)+k`, every solution is a perfect power `g = b^k` whose base satisfies
`digitsum(b^k) = b - k`. This is **enumerable**: for `k` up to ~100 and `b` up to
~10^4, brute-force `b` and keep pairs with `digitsum(b^k)+k == b`. (There are a
little over a hundred such pairs — e.g. `1331=11^3`, `27000=30^3`, etc.) The
server's `(g1,k1),(g2,k2)` are drawn from this set (my local enumeration had to
extend to `k≈96/100` to match the live instance).

For each candidate pair, compute `p = nextprime(g1)`, `q = nextprime(g2)`,
`d = e^-1 mod (p-1)(q-1)`. Test a candidate against the ledger: from a
proposal-1 block, `r = H(d, user.x, height)`, then
`sk = (s - r) * e_block^-1 mod N` with `e_block = H(R, pk, proposal, ballot)`.
The correct `d` is the one for which `sk*G == pk` (verified against the public
`users` output). This recovers `d` uniquely.

### 2. Recover alice/bob/carol's private keys and pass proposal 2

With `d`, compute `r = H(d, user.x, height)` for the three proposal-1 blocks and
solve each `sk = (s - r) * e_block^-1 mod N` as above. This yields the private
keys of alice, bob and carol (each verified by `sk*G == pk`).

Then use the `vote` command normally: for each of `alice`, `bob`, `carol`, submit
their recovered key to `login`, choose `yes`, and `chain.submit(..., 2, True)`.
Their ballots become their public keys (non-`(0,0)`), so `tally(chain, users, 2)`
reaches `20+20+10 = 50 = total stake` — proposal 2 passes unanimously. (`you`
has stake 0 and is irrelevant.)

### 3. Recover the Guardian secret `_x` from biased nonces (HNP + LLL)

Call `checkpoint` up to 128 times, each returning `(head, R, s)` with
`s_i = k_i + e_i*_x mod N`, `e_i = H("checkpoint", R_i, pk, head_i)`, and
`k_i < 2^250` (6 bits of bias). This is a Hidden Number Problem. With `e_N`
invertible, set `a_i = e_i * e_N^-1 mod N` and build the lattice basis:

```
[ N  0  ... 0    0 ]
[ 0  N  ... 0    0 ]
[ ...             ]
[ a_1 a_2 ... a_{m-1} 1 ]
```

Run LLL (fpylll/sympy) and solve the closest-vector problem for the target
`(s_1, ..., s_m)` to obtain the small `k_i`; then `_x = (s_i - k_i) * e_i^-1 mod N`.
About 100+ signatures are needed — 6 bits × 128 ≈ 768 bits of constraints, which
is comfortably enough (fewer samples leave the solution non-unique).

### 4. Assemble

1. `users` → public keys/stakes; `ledger` → the three proposal-1 blocks.
2. Enumerate `d` (step 1), recover the three user keys (step 2), vote `yes` for
   alice/bob/carol.
3. Collect 128 checkpoints, LLL/HNP → `_x` (step 3).
4. Forge a release signature for the printed `order`: pick `k`, `R = k*G`,
   `e = H("release", R, pk, order)`, `s = k + e*_x mod N`; send `(R.x, R.y, s)`
   to `release`. With proposal 2 passed and a valid signature, the server prints
   `FLAG`.

## Notes

- The old writeup's suggestion of "forging ballots with garbage `s`" was wrong:
  `vote` requires `login(k)` with the correct secret key, and `submit` uses that
  `k` for the signature. The keys must actually be recovered — which is exactly
  what the `d` enumeration enables.
- The RSA modulus `n` is never used on the wire; only `e` is printed, and `d` is
  a hidden hash input. Recovering `d` therefore requires enumerating the special
  `(g,k)` generator, not factoring a public modulus.

## Recreation

`../recreate/` contains the exact `chall.py` plus a `chall_secrets.py` shim with a
random `FLAG` and a `getRandom()` satisfying the invariant. Run it with socat and
apply the steps above end-to-end to validate the technique offline.
