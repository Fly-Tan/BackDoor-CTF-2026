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

---

## Writeup integration pass

Answered for the request: *"Integrate all writeups for BackDoorCTF 2026 from
ctf.krauq.com into the repo, make sure all source files are there, recreate live
instances if needed, so the writeups can be followed."*

### What was added

- **All 29 writeups** from <https://ctf.krauq.com/backdoorctf-2026> are now in the
  archive. `ctf.krauq.com/backdoorctf-2026.md` is a single 480 KB GitBook page; it was
  split per challenge, `##### Description` / `##### Solution` normalised to `##`, and each
  section written to `<Category>/<Challenge>/writeup/`:
  - `writeup/writeup.md` for the 19 challenges that had no writeup before;
  - `writeup/krauq.md` for the 10 challenges that already shipped a writeup (4 team
    solves, NO HO HO analysis, 6 Web writeups from miauzxw) — the existing file is kept
    and cross-links to the new one, so nothing was overwritten.
  - `Misc/Welcome` is not covered by the site (it was the 100-pt giveaway); its existing
    writeup stands alone.
- Every imported writeup opens with a header block: points/solves, `../description.md`,
  handout path, local instance address, the exact command to start the recreation, and a
  note that scripts still pointing at `136.71.x.x` should use `127.0.0.1:<port>`.
- Attachment references in the text were rewritten from `attachments/<file>` to
  `files/<file>` (3 files), so the scripts run from the challenge directory as written.
- [WRITEUPS.md](WRITEUPS.md) — new master index: per category, every challenge with its
  writeup(s), handout, local instance and run instructions.

### What was fixed to make the writeups actually followable

| Area | Problem found | Fix |
|---|---|---|
| 6 Web writeups | all 23 screenshot links pointed at `img/<slug>/screenN.png`, files live at `img/screenN.png` | paths corrected; every relative link in the repo now resolves |
| `Pwn/waypoint`, `Pwn/sstvDecoder` | `run.sh`, `challenge`, `ld-linux` committed without the exec bit (git mode 100644) | mode set to 100755 in the index |
| `Crypto/unWrapped` | handout ships no `data/`, no secrets and no entrypoint: `app` was `None` and `python3 server.py` exited immediately | added `recreate/make_data.py` (synthetic `server_secrets.json`, AES-128-CBC MPEG-TS segments per the handout KDF, placeholder flag in a late packet) + `recreate/run.sh` (uvicorn on :6010); all 6 endpoints now answer and the segments decrypt with `kdf.decrypt_segment` |
| `Web/Cache Out!` | Varnish stack never served the app: POSTs were hashed (Varnish re-fetched them as GET → 405), the bot fetched the app directly instead of through the edge, `/dashboard` was cached across sessions (empty ticket list), the review page overwrote a visitor's `session` cookie with `bot-admin`, and Varnish 7.6 rewrites `Date` so the writeup's frozen-`Date` oracle never matched | VCL: pass non-GET + non-review/docs requests, cache only stored reviews; bot browses through `varnish`; bot cookie only returned to the bot; timestamp carried in `X-Origin-Date` (probe compares it, falling back to `Date`); `/dashboard` bug (`mine.items()` on a list) fixed. Prefix oracle now returns HIT for `flag{l`, `flag{lo`, `flag{loc` and MISS for `flag{a`, `flag{z`, `flag{lox` |
| `Web/WrapVault` | export returned the raw `<iframe>` tag instead of the rendered frame (no headless Chrome), so the flag never appeared; solver read the recap id from a `Location` header that urllib had already followed, and an expected 403 crashed a login thread | export now fetches loopback iframes inside the container and inlines them; `/internal/flag` answers loopback only; solver uses `geturl()` and tolerates 403s. Verified end-to-end: `flag{local_placeholder_wrapvault}` comes back in the export |
| `Web/Formforge` | `Dockerfile` had `COPY app/package*.json ./ 2>/dev/null \|\| true` — COPY has no shell, the build died on `lstat /2>/dev/null`; the bot's `mcr.microsoft.com/playwright:v1.65.1-jammy` image is too large for a `vfs` Docker sandbox | line dropped (the app has no package.json; `npm i express sanitize-html@2.17.5` stays); added `recreate/local/run.sh` — app + locally installed Playwright webkit bot, no Docker; `./run.sh stop` tears down |
| `Web/Gift Wrapper` | `docker compose up` aborted: `private/flag.env` and `private/token.env` are referenced but were never in the handout; `cpuset: 6,7` / `0-5` makes the stack refuse to start on any host with <8 vCPU (`invalid cpuset`); and the 5-service stack does not fit in a sandbox whose Docker uses `vfs` (the `node:25` base alone expands to ~9 GB) | both env files shipped with placeholder values; cpuset lines commented out with a note; added `local/run.sh` — the same stack without Docker (nginx cache + ingress, vault/web/bot as node processes, 6012/6013 as before) |
| `Web/Formforge` | compose required `FLAG`/`MOD_TOKEN` to be exported before it would even parse | defaults added (override via env still works) |
| 5 compose stacks | all defaulted to project name `recreate`, so two stacks collided on container names | distinct `name:` per stack (`backdoor-cache-out`, `backdoor-snipstash`, `backdoor-wrapvault`, `backdoor-formforge`, `wrapped`) |

### Smoke test (this pass)

- Native services started and answered on their documented ports: Chainvote, matcha,
  Silicon Wrapped, unWrapped, Your Year in Fraud (model mode), NO HO HO, Clearloom, and the
  four Pwn binaries (`run.sh` / `./challenge` / `./chall` banners).
- Docker stacks built and served: Cache Out! (:6014, prefix oracle verified), SnipStash (:6017),
  WrapVault (:6015, full race → export solve verified), Formforge app (:3000).
- Gift Wrapper ran natively via `local/run.sh` (Docker `vfs` cannot hold it): studio :6012 and
  vault :6013 answered; cache key confirmed query-blind (`/studio?team=T&html=X` MISS then
  `/studio?team=T` HIT serving the injected body); vault ETag length flips with a matching
  search (`6ed-…` vs `6c8-…`); a `/api/report` submission was picked up and a full bot visit
  (flag note typed into the vault, then the studio page opened in Chromium) completed.
- Formforge ran natively via `local/run.sh` (app :3000 + Playwright webkit bot). The writeup's
  CSP-bypass payload, reported through `/api/forms` and `/forms/<id>/report`, made the bot fetch
  `/moderator/export` and navigate to a local collector with `flag{local_placeholder_formforge}`
  in the URL — full end-to-end solve verified.
- `docker compose config` valid for all five stacks; each stack now has its own compose project name.
- Everything above ran with the placeholder flags in this repo; the original services are
  offline and CTFd never exposed submitted flags.
