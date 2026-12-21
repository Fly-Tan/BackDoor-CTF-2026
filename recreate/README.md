# BackDoorCTF 2026 — local challenge recreations

This tree contains **offline, runnable copies** of the challenges that originally required a live instance from the challenge provider (`nc`/HTTP services). The original services were taken down when the event ended (2026-12-20 12:00 UTC), so these recreations let you keep practising.

> **Flags are placeholders.** Real flags were server-side and are not exposed by CTFd's API or the handouts. Each recreation uses a local placeholder flag — set your own `FLAG`/`MOD_TOKEN` where supported. Exact submitted flag strings can be recovered from your own CTFd submission history (Challenge → Submissions tab).

## What's here

| Challenge | Type | Source | Launch |
|---|---|---|---|
| Web/Formforge | Node app + Playwright bot | full source + Dockerfile | `docker compose up` |
| Web/Clearloom | Python Flask | full source | `python server.py` / Dockerfile optional |
| Web/Gift-Wrapper | Next.js multi-service | full source + Dockerfiles | `docker compose up` |
| Crypto/unWrapped | Python HTTP service | full source | `python server.py` |
| Crypto/Chainvote | Python nc service | exact `chall.py` + shim | `socat` wrapper |
| Crypto/matcha-mistki-marx | Python nc service | exact `chall.py` + Dockerfile | Dockerfile / `socat` |
| Pwn/Chronicle | ELF + Scudo | exact binary + libs + run.sh | `./run.sh` + socat |
| Pwn/waypoint | ELF + Scudo | exact binary + libs + run.sh | `./run.sh` + socat |
| Pwn/sstvDecoder | ELF + libs | exact binary + libs | socat wrapper |
| Pwn/Muscleman | ELF + musl libc | exact binary + libc | socat wrapper |

## Challenges NOT recreated (no server material in handout)

These were live-service challenges whose handout contained no server code or binary. Only the original endpoint is recorded in `../<category>/<name>/description.md`:

- `Web/Cache Out!` — http://136.71.2.216:6014 (no files)
- `Web/SnipStash` — http://136.71.2.216:6017 (no files)
- `Web/WrapVault` — http://136.71.2.216:6015 (no files)
- `Misc/NO HO HO` — nc 136.71.32.116 6005 (no files)
- `Crypto/Silicon Wrapped` — nc 136.71.32.116 6006 (only Verilog handout; hardware/FPGA simulation needed)
- `Crypto/Your Year in Fraud` — nc 136.71.32.116 6001 (only EZKL circuit; proof service needed)
- `Crypto/...` others with no service are static-analysis challenges and don't need recreation.

A `RECREATE-NOTE.md` with guidance for each of these is placed in `recreate/<category>/<name>/`.

## Generic nc-wrapper recipe (for the pwn/crypto TCP services)

```sh
# from inside the challenge's server/ directory, e.g. recreate/Pwn/Muscleman/server
socat -T600 TCP-LISTEN:<PORT>,reuseaddr,fork EXEC:"<COMMAND>"
```

- Muscleman: `EXEC:"./public/chall"` (the binary uses `./libc.so` as interpreter — run from `public/`).
- Chronicle/waypoint: `EXEC:"./run.sh"` (run.sh sets up the bundled loader + libscudo).
- sstvDecoder: `EXEC:"LD_LIBRARY_PATH=./lib ./challenge"`.
- Chainvote: `EXEC:"python3 -u chall.py"`.
- matcha: `EXEC:"python3 -u chall.py"` (or use the provided Dockerfile).

Then connect with `nc 127.0.0.1 <PORT>`.

## Verifying a recreation

For each challenge, `server/` is a byte-for-byte copy of the shipped handout (plus a placeholder flag module / shim where noted). Run it, confirm the banner/menu appears, and run your exploit against localhost to validate the technique. Writeups for the four solved challenges live in `../<category>/<name>/writeup/` and describe the exact vulnerabilities.
