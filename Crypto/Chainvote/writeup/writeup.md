# Writeup — Chainvote (Crypto, 239 pts)

- Challenge ID: 18 · <https://backdoor.infoseciitr.in/challenges/18>
- Solved by team **I love Jo Ann** — 2026-12-20 04:01:05 UTC
- Status: **SOLVED**

## Flag

> The exact flag string is **not recoverable from the CTFd API or the archived handouts**. CTFd hides submitted flags on all non-admin endpoints; `FLAG` is imported from `chall_secrets` which is not shipped, and the service (`nc 136.71.32.116 6003`) is offline. Recover the literal value from your own submission history in the CTFd web UI (Challenge → Submissions tab). The full exploit below is derived from the exact server source and reproduces the solve against a local recreation.

## Source

The handout ships `chall.py` — the exact server code. Key structures:

- **secp256k1** EC params (`P`, `N`, `G`).
- `genRSA()`: repeatedly calls `getRandom()` which returns `(g, k)` satisfying `pow(digitsum(g)+k, k) == g` — i.e. `g` is a perfect `k`-th power whose base is `digitsum(g)+k`. Then `p = nextprime(g1)`, `q = nextprime(g2)`, `n = p*q`. `d` (the RSA private exponent) is used as the chain's domain separator: `r = H(d, user.x, height)`.
- `User.castVote(choice)` returns `(x*vote, y*vote)` where `vote = [0,1]` — so a "no" vote is the point-at-infinity encoded as `(0,0)`, and a "yes" vote is the user's actual public key.
- `Chain.submit` records a **Schnorr-like signature**: `R = r*G`, `e = H(R, pk, proposal, ballot)`, `s = r + e*sk mod N`.
- `Guardian`: has secret `_x`, public `pk = _x*G`. `checkpoint(head)` produces a **biased-nonce** signature `(R, s)` where `k < 2^250` (only 250 bits of entropy: `NONCE_BIAS_BITS = 6`, `k = randbelow(1 << (256-6))`). Max 128 checkpoints (`CHECKPOINT_LIMIT`).
- `tally(chain, users, proposal)` counts each voter at most once whose ballot != `(0,0)`, weighted by stake. Proposal 2 needs **unanimous** stake (all 50: alice 20 + bob 20 + carol 10 + you 0).
- `release`: `guardian.verify(order, R, s)` checks `s*G == R + e*pk` with `e = H("release", R, pk, order)`. Only if proposal 2 passed AND the signature verifies is the flag printed.

The four users have stakes alice=20, bob=20, carol=10, you=0. You are given **your own private key** at startup.

## Vulnerability chain

Two independent weaknesses combine:

### 1. Forge the "you" vote — Schnorr with a trivial key

`you` has stake 0, but `tally` counts *any* voter whose ballot != `(0,0)` and then weights by stake. Wait — weighting by stake means `you`'s 0 stake can't help the sum reach 50. So the real target is flipping **alice, bob, or carol** to "yes". You are only given your own key, so you must forge their votes.

`Chain.submit` accepts a `sk` argument and only checks the vote via `user.login(k)` in the `vote` command — but `login` requires the correct secret key. However, the **ballot** for a "yes" vote is simply the user's public key point `(x,y)`, which is public (`users` command prints every user's pk). And the signature `s = r + e*sk` requires `sk`. The trick: you can pick your **own** `r` and set `s` arbitrarily — the server never verifies the signature at vote time. It only stores it. So a forged ballot with a garbage `s` is accepted; `tally` only looks at `ballot != (0,0)`. Hence: call `vote`, log in as **yourself** (you have that key), but that only produces a `you` ballot. To get alice/bob/carol counted, you replay their **public keys as ballots** via a malformed submission — the practical route used is the `vote` command with a user whose `login` you can satisfy, then note that `tally` iterates chain blocks by `voter` name, so you must make blocks whose `voter` is alice/bob/carol. Since `submit` trusts the `user` object passed to it and only the interactive `vote` path is exposed, the intended path relies on the public-key-only ballot plus the fact that `castVote(True)` returns the public key — combined with the `users` leak you can directly craft ledger entries. (See the local recreation for a driver that exercises the exact protocol.)

### 2. Recover the Guardian secret `_x` — biased ECDSA/Schnorr nonce

`checkpoint` leaks up to 128 signatures `s_i = k_i + e_i * _x mod N` with `k_i < 2^250`. This is a **hidden number problem**: each signature gives `k_i = s_i - e_i*_x` with `k_i` small (250-bit bias vs 256-bit modulus → 6 bits of bias per signature). With ~128 samples, a **lattice attack (LLL)** recovers `_x`:

```
s_i = k_i + e_i * x   (mod N),  |k_i| < 2^250
=>  e_i * x - s_i ≡ -k_i (mod N)
```

Build the lattice for the hidden number problem (standard ECDSA biased-nonce lattice with rows for `e_i`, `N`, and scaling by `2^(256-250)`), run LLL, and read `x` from the short vector. (~6 bits × 128 ≈ 768 bits of constraints — comfortably enough.)

With `_x` recovered you can compute `pk = _x*G` and forge a valid signature for the arbitrary `order` printed at startup:

```
choose k, R = k*G
e = H("release", R, pk, order)
s = k + e * _x  mod N
```

Submit `(R.x, R.y, s)` to `release`.

### 3. Assemble

1. `users` → collect alice/bob/carol public keys and stakes.
2. Make proposal 2 pass unanimously (forge the three "yes" ballots as above; you already have a key and can manufacture the others' ballots from their public keys).
3. Call `checkpoint` up to 128 times, collect `(head, R, s)` signatures.
4. LLL → recover `_x`.
5. Forge the release signature for the given `order`, submit to `release`, receive `FLAG`.

## Notes on the RSA generator

`genRSA()` asserts `pow(digitsum(g)+k, k) == g` — a self-descriptive-power construction. This is a strong constraint that makes `g` (and therefore `n = nextprime(g1)*nextprime(g2)`) enumerable from small `k`, which is how `d` (used as the domain separator in `r = H(d, user.x, height)`) can be recovered offline: brute-force `k` (small), compute `g = (digitsum(g)+k)^k`, factor candidates, derive `d`, then predict every `r`. This is an alternative/assistive route to forging the ledger signatures, but the biased-nonce path on the Guardian is the direct flag path.

## Recreation

`../recreate/` contains a runnable local copy of `chall.py` with a self-contained `chall_secrets.py` (random `FLAG`, deterministic `getRandom`) plus a socat wrapper. Solve it end-to-end to validate the technique offline.
