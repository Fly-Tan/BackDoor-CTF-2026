# Archive audit — source files vs. live services

Answered for the request: *"Are all challenge source files there? Are there any
that need interaction with a website / nc service? If so, recreate the instance
and push it."*

## Bottom line

- All **30** challenges are archived with `description.md`.
- **21** have a downloadable handout in `files/`; **9 have no files** at all
  (external Google Drive / Hugging Face links, or pure black-box services).
- **16** challenges need a live service (nc or HTTP). **All 16 now have a local
  recreation** in `<category>/<challenge>/recreate/` (see [recreate index](recreate/README.md)).
- **14** challenges are fully offline (source/binary/Rev/Forensics or file-only).

## Challenges by type

### Live service (nc / HTTP) — 16, all recreated

| Challenge | Connection | Handout files | Recreation |
|---|---|---:|---|
| Chainvote | nc 6003 | 1 (exact `chall.py`) | exact source + shim |
| matcha, mistki & marx | nc 6009 | 1 | exact source + Dockerfile |
| Silicon Wrapped | nc 6006 | 1 (Verilog) | self-consistent model + real Ascon |
| Your Year in Fraud | nc 6001 | 1 (EZKL, 124 MB) | model verifier + optional real `ezkl` |
| unWrapped | http 6010 | 1 | full server source |
| NO HO HO | nc 6005 | 0 (black box) | self-consistent terminal + side channel |
| Chronicle | nc 6025 | 1 | exact ELF + run.sh |
| Muscleman | nc 6028 | 1 | exact ELF + musl |
| sstvDecoder | nc 6023 | 1 | exact ELF + libs |
| waypoint | nc 6026 | 1 | exact ELF + run.sh |
| Cache Out! | http 6014 | 0 | Flask + Varnish rebuild |
| Clearloom | http 7000 | 1 | full source |
| Formforge | http 6011 | 1 | full source + bot |
| Gift Wrapper | http 6012 | 1 | full source (Next.js) |
| SnipStash | http 6017 | 0 | Flask rebuild |
| WrapVault | http 6015 | 0 | Express rebuild |

### Offline — 14 (no live service needed)

| Category | Challenges | Files |
|---|---|---|
| Crypto | Non-Aligned Resonance | 1 |
| Forensics | Dead Ringer 1, Dead Ringer 2, Up to Date | 0 (Up to Date's attachment was a Google Drive quota-limited 8.6 GB image) |
| Misc | couch potato, Dependency Hell, Drinks, Nameplate, Welcome, Out of Scope | 1/1/1/0/0/1 |
| Rev | fun-n-games, Real Mario, tetris, Understand The Flow | 1 each |

`Nameplate` (no files) points to external Google Drive + Hugging Face dataset
links; `Dead Ringer 1/2`, `Welcome`, `Up to Date` have no handout (Up to Date's
attachment could not be downloaded — Drive quota exceeded). None need a live
service.

## Notes

- Recreations use **placeholder flags**; real flags are server-side and not
  exposed by CTFd's user API. Set your own in each `recreate/server/flag.txt`.
- The three black-box live services (NO HO HO, Silicon Wrapped, Your Year in
  Fraud) had no published server encoding, so their recreations are
  **self-consistent** (same protocol, same crypto/structure, solvable with the
  included solver) rather than byte-identical to the original.
