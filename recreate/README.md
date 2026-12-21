# BackDoorCTF 2026 — local challenge recreations (index)

Each challenge that needed a live instance now carries its **own** recreation inside its challenge folder:

```
<Category>/<Challenge>/recreate/
```

This keeps all material for a challenge (description, handout `files/`, writeup, and a runnable offline copy) in one place. The top-level `recreate/` directory is just this index.

> **Flags are placeholders.** Real flags were server-side and are not exposed by CTFd's API or the handouts. Each recreation uses a local placeholder flag — set your own `FLAG`/`MOD_TOKEN` where supported. Exact submitted flag strings can be recovered from your own CTFd submission history (Challenge → Submissions tab).

## Runnable recreations (full source or exact binary)

| Challenge | Type | Source | Launch | Folder |
|---|---|---|---|---|
| Formforge | Node app + Playwright bot | full source + Dockerfile | `docker compose up --build` (:3000) or `local/run.sh` (no Docker) | [`Web/Formforge/recreate`](../Web/Formforge/recreate) |
| Clearloom | Python Flask | full source | `python server.py` | [`Web/Clearloom/recreate`](../Web/Clearloom/recreate) |
| Gift Wrapper | Next.js multi-service | full source + Dockerfiles | `docker compose up --build` (needs `private/{flag,token}.env`, shipped) **or** `local/run.sh` (nginx + node, no Docker) | [`Web/Gift Wrapper/recreate`](../Web/Gift%20Wrapper/recreate) |
| unWrapped | FastAPI HTTP service | full source + synthetic secrets/segments | `./run.sh` (port 6010) | [`Crypto/unWrapped/recreate`](../Crypto/unWrapped/recreate) |
| Chainvote | Python nc service | exact `chall.py` + shim | `socat` wrapper | [`Crypto/Chainvote/recreate`](../Crypto/Chainvote/recreate) |
| matcha, mistki & marx | Python nc service | exact `chall.py` + Dockerfile | Dockerfile / `socat` | [`Crypto/matcha, mistki & marx/recreate`](../Crypto/matcha%2C%20mistki%20%26%20marx/recreate) |
| Chronicle | ELF + Scudo | exact binary + libs + run.sh | `./run.sh` + socat | [`Pwn/Chronicle/recreate`](../Pwn/Chronicle/recreate) |
| waypoint | ELF + Scudo | exact binary + libs + run.sh | `./run.sh` + socat | [`Pwn/waypoint/recreate`](../Pwn/waypoint/recreate) |
| sstvDecoder | ELF + libs | exact binary + libs | socat wrapper | [`Pwn/sstvDecoder/recreate`](../Pwn/sstvDecoder/recreate) |
| Muscleman | ELF + musl libc | exact binary + libc | socat wrapper | [`Pwn/Muscleman/recreate`](../Pwn/Muscleman/recreate) |
| Your Year in Fraud | Python nc + real `ezkl` | genuine binary + full circuit | `./serve.sh` (port 6001; `MODE=real ./serve.sh` after `./setup.sh`) | [`Crypto/Your Year in Fraud/recreate`](../Crypto/Your%20Year%20in%20Fraud/recreate) |

## Black-box challenges — locally built instances

These had no server material in the handout, but the description / writeups describe their behaviour closely enough to rebuild a faithful practice instance (placeholder flags):

| Challenge | Instance | Folder |
|---|---|---|
| Cache Out! | Flask + Varnish 7.6 + ESI + admin bot (`docker compose up --build` → :6014, solver `solve/probe.py`) | [`Web/Cache Out!/recreate`](../Web/Cache%20Out!/recreate) |
| SnipStash | Flask + CSP nonce + webpack publicPath pollution + admin bot | [`Web/SnipStash/recreate`](../Web/SnipStash/recreate) |
| WrapVault | Express + async-onboarding race + PDF export | [`Web/WrapVault/recreate`](../Web/WrapVault/recreate) |
| NO HO HO | smart-lock terminal (6-digit PIN in system files, 3-attempt lockout) | [`Misc/NO HO HO/recreate`](../Misc/NO%20HO%20HO/recreate) |
| Silicon Wrapped | FPGA Ascon DMR fault oracle + genuine Ascon + DFA solver | [`Crypto/Silicon Wrapped/recreate`](../Crypto/Silicon%20Wrapped/recreate) |

All 16 live-service challenges now have a runnable local recreation. `sstvDecoder` and the Pwn binaries ship the exact handout binaries; `Your Year in Fraud` ships the genuine `ezkl` + full circuit. The three black-box `nc` services had no published server encoding, so their recreations reproduce the observed protocol with a self-consistent, solvable model:

| Challenge | Instance | Folder |
|---|---|---|
| NO HO HO | smart-lock terminal; WiFi-CSI + power side-channel PIN recovery, scrypt escrow, 3-attempt rotation | [`Misc/NO HO HO/recreate`](../Misc/NO%20HO%20HO/recreate) |
| Silicon Wrapped | Ascon-AEAD128 + (7,4) Hamming RO-PUF service, real crypto verified against handout test vector | [`Crypto/Silicon Wrapped/recreate`](../Crypto/Silicon%20Wrapped/recreate) |
| Your Year in Fraud | zkML proof oracle; model verifier + real `ezkl verify` mode | [`Crypto/Your%20Year%20in%20Fraud/recreate`](../Crypto/Your%20Year%20in%20Fraud/recreate) |

## Generic nc-wrapper recipe (for the pwn/crypto TCP services)

```sh
# from inside a challenge's server/ directory
socat -T600 TCP-LISTEN:<PORT>,reuseaddr,fork EXEC:"<COMMAND>"
```

- Muscleman: `EXEC:"./public/chall"` (binary uses `./libc.so` — run from `public/`).
- Chronicle/waypoint: `EXEC:"./run.sh"` (sets bundled loader + libscudo).
- sstvDecoder: `EXEC:"LD_LIBRARY_PATH=./lib ./challenge"`.
- Chainvote / matcha: `EXEC:"python3 -u chall.py"`.
- NO HO HO: `./serve.sh` (self-contained side-channel terminal) or `EXEC:"python3 -u server.py"` (alternate, optional `PIN=`).
- Silicon Wrapped: `./serve.sh` (Ascon/Hamming service) or `EXEC:"python3 -u server.py"` (alternate DFA oracle, optional `KEY=`).
- Your Year in Fraud: `./serve.sh` (model mode) or `MODE=real ./serve.sh` / `EXEC:"python3 -u server.py"` after `setup.sh` (real `ezkl`).

Then `nc 127.0.0.1 <PORT>`.

## Verifying a recreation

For the source/binary recreations, `server/` is a byte-for-byte copy of the shipped handout (plus a placeholder flag module / shim where noted). For the black-box Web challenges, the instance is a faithful rebuild from the writeup. Run it, confirm the banner/page appears, and run your exploit against localhost to validate the technique. Writeups live in `<Category>/<Challenge>/writeup/` — including the six external writeups from [miauzxw/backdoorctf-2026](https://github.com/miauzxw/backdoorctf-2026).
