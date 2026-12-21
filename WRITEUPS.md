# Writeup index — BackDoorCTF 2026

Every challenge in this archive, with links to its **writeup(s)**, its handout and — where the
challenge needed a live service — a runnable local recreation.

Two independent writeup sources are integrated:

- **krauq** — the community writeups published at <https://ctf.krauq.com/backdoorctf-2026> (all 29 challenges that site covers; `writeup/writeup.md` or `writeup/krauq.md`).
- **own / miauzxw** — this team's solve writeups for the 4 solved challenges, the NO HO HO analysis, and the 6 Web writeups from [miauzxw/backdoorctf-2026](https://github.com/miauzxw/backdoorctf-2026).

Each writeup starts with a header block giving the handout path, the local instance address and the
command to start it, so the exploit in the text can be run offline against `127.0.0.1`.

> Flags in recreations are placeholders. The original services are offline and CTFd never exposed
> submitted flags on user endpoints — see [SOLVED.md](SOLVED.md).

## Crypto (6)

| Challenge | Pts | Solves | Writeup(s) | Handout | Local instance |
|---|---:|---:|---|---|---|
| [Chainvote](Crypto/Chainvote/description.md) | 239 | 365 | [writeup.md](Crypto/Chainvote/writeup/writeup.md) · [krauq](Crypto/Chainvote/writeup/krauq.md) | [files/](Crypto/Chainvote/files) (1) | [`nc 127.0.0.1 6003`](Crypto/Chainvote/recreate) |
| [Non-Aligned Resonance](Crypto/Non-Aligned Resonance/description.md) | 410 | 215 | [krauq](Crypto/Non-Aligned Resonance/writeup/writeup.md) | [files/](Crypto/Non-Aligned Resonance/files) (1) | offline |
| [Silicon Wrapped](Crypto/Silicon Wrapped/description.md) | 452 | 157 | [krauq](Crypto/Silicon Wrapped/writeup/writeup.md) | [files/](Crypto/Silicon Wrapped/files) (1) | [`nc 127.0.0.1 6006`](Crypto/Silicon Wrapped/recreate) |
| [Your Year in Fraud](Crypto/Your Year in Fraud/description.md) | 467 | 132 | [krauq](Crypto/Your Year in Fraud/writeup/writeup.md) | [files/](Crypto/Your Year in Fraud/files) (1) | [`nc 127.0.0.1 6001`](Crypto/Your Year in Fraud/recreate) |
| [matcha, mistki & marx](Crypto/matcha, mistki & marx/description.md) | 489 | 76 | [krauq](Crypto/matcha, mistki & marx/writeup/writeup.md) | [files/](Crypto/matcha, mistki & marx/files) (1) | [`nc 127.0.0.1 6009`](Crypto/matcha, mistki & marx/recreate) |
| [unWrapped](Crypto/unWrapped/description.md) | 494 | 59 | [krauq](Crypto/unWrapped/writeup/writeup.md) | [files/](Crypto/unWrapped/files) (1) | [`http://127.0.0.1:6010`](Crypto/unWrapped/recreate) |

## Forensics (3)

| Challenge | Pts | Solves | Writeup(s) | Handout | Local instance |
|---|---:|---:|---|---|---|
| [Dead Ringer 1](Forensics/Dead Ringer 1/description.md) | 492 | 68 | [krauq](Forensics/Dead Ringer 1/writeup/writeup.md) | — | offline |
| [Dead Ringer 2](Forensics/Dead Ringer 2/description.md) | 499 | 31 | [krauq](Forensics/Dead Ringer 2/writeup/writeup.md) | — | offline |
| [Up to Date](Forensics/Up to Date/description.md) | 435 | 183 | [krauq](Forensics/Up to Date/writeup/writeup.md) | — | offline |

## Misc (7)

| Challenge | Pts | Solves | Writeup(s) | Handout | Local instance |
|---|---:|---:|---|---|---|
| [Dependency Hell](Misc/Dependency Hell/description.md) | 224 | 375 | [krauq](Misc/Dependency Hell/writeup/writeup.md) | [files/](Misc/Dependency Hell/files) (1) | offline |
| [Drinks](Misc/Drinks/description.md) | 477 | 111 | [krauq](Misc/Drinks/writeup/writeup.md) | [files/](Misc/Drinks/files) (1) | offline |
| [NO HO HO](Misc/NO HO HO/description.md) | 439 | 178 | [writeup.md](Misc/NO HO HO/writeup/writeup.md) · [krauq](Misc/NO HO HO/writeup/krauq.md) | — | [`nc 127.0.0.1 6005`](Misc/NO HO HO/recreate) |
| [Nameplate](Misc/Nameplate/description.md) | 480 | 104 | [krauq](Misc/Nameplate/writeup/writeup.md) | — | offline |
| [Out of Scope](Misc/Out of Scope/description.md) | 391 | 236 | [krauq](Misc/Out of Scope/writeup/writeup.md) | [files/](Misc/Out of Scope/files) (1) | offline |
| [Welcome](Misc/Welcome/description.md) | 100 | 969 | [writeup.md](Misc/Welcome/writeup/writeup.md) | — | offline |
| [couch potato](Misc/couch potato/description.md) | 100 | 520 | [krauq](Misc/couch potato/writeup/writeup.md) | [files/](Misc/couch potato/files) (1) | offline |

## Pwn (4)

| Challenge | Pts | Solves | Writeup(s) | Handout | Local instance |
|---|---:|---:|---|---|---|
| [Chronicle](Pwn/Chronicle/description.md) | 271 | 342 | [writeup.md](Pwn/Chronicle/writeup/writeup.md) · [krauq](Pwn/Chronicle/writeup/krauq.md) | [files/](Pwn/Chronicle/files) (1) | [`nc 127.0.0.1 6025`](Pwn/Chronicle/recreate) |
| [Muscleman](Pwn/Muscleman/description.md) | 100 | 475 | [writeup.md](Pwn/Muscleman/writeup/writeup.md) · [krauq](Pwn/Muscleman/writeup/krauq.md) | [files/](Pwn/Muscleman/files) (1) | [`nc 127.0.0.1 6028`](Pwn/Muscleman/recreate) |
| [sstvDecoder](Pwn/sstvDecoder/description.md) | 468 | 129 | [krauq](Pwn/sstvDecoder/writeup/writeup.md) | [files/](Pwn/sstvDecoder/files) (1) | [`nc 127.0.0.1 6023`](Pwn/sstvDecoder/recreate) |
| [waypoint](Pwn/waypoint/description.md) | 445 | 169 | [krauq](Pwn/waypoint/writeup/writeup.md) | [files/](Pwn/waypoint/files) (1) | [`nc 127.0.0.1 6026`](Pwn/waypoint/recreate) |

## Rev (4)

| Challenge | Pts | Solves | Writeup(s) | Handout | Local instance |
|---|---:|---:|---|---|---|
| [Real Mario](Rev/Real Mario/description.md) | 456 | 151 | [krauq](Rev/Real Mario/writeup/writeup.md) | [files/](Rev/Real Mario/files) (1) | offline |
| [Understand The Flow](Rev/Understand The Flow/description.md) | 413 | 211 | [krauq](Rev/Understand The Flow/writeup/writeup.md) | [files/](Rev/Understand The Flow/files) (1) | offline |
| [fun-n-games](Rev/fun-n-games/description.md) | 338 | 288 | [krauq](Rev/fun-n-games/writeup/writeup.md) | [files/](Rev/fun-n-games/files) (1) | offline |
| [tetris](Rev/tetris/description.md) | 250 | 357 | [krauq](Rev/tetris/writeup/writeup.md) | [files/](Rev/tetris/files) (1) | offline |

## Web (6)

| Challenge | Pts | Solves | Writeup(s) | Handout | Local instance |
|---|---:|---:|---|---|---|
| [Cache Out!](Web/Cache Out!/description.md) | 493 | 63 | [writeup.md](Web/Cache Out!/writeup/writeup.md) · [krauq](Web/Cache Out!/writeup/krauq.md) | — | [`http://127.0.0.1:6014`](Web/Cache Out!/recreate) |
| [Clearloom](Web/Clearloom/description.md) | 452 | 157 | [writeup.md](Web/Clearloom/writeup/writeup.md) · [krauq](Web/Clearloom/writeup/krauq.md) | [files/](Web/Clearloom/files) (1) | [`http://127.0.0.1:8001`](Web/Clearloom/recreate) |
| [Formforge](Web/Formforge/description.md) | 400 | 227 | [writeup.md](Web/Formforge/writeup/writeup.md) · [krauq](Web/Formforge/writeup/krauq.md) | [files/](Web/Formforge/files) (1) | [`http://localhost:3000`](Web/Formforge/recreate) |
| [Gift Wrapper](Web/Gift Wrapper/description.md) | 484 | 91 | [writeup.md](Web/Gift Wrapper/writeup/writeup.md) · [krauq](Web/Gift Wrapper/writeup/krauq.md) | [files/](Web/Gift Wrapper/files) (1) | [`http://127.0.0.1:6012`](Web/Gift Wrapper/recreate) |
| [SnipStash](Web/SnipStash/description.md) | 473 | 119 | [writeup.md](Web/SnipStash/writeup/writeup.md) · [krauq](Web/SnipStash/writeup/krauq.md) | — | [`http://127.0.0.1:6017`](Web/SnipStash/recreate) |
| [WrapVault](Web/WrapVault/description.md) | 474 | 116 | [writeup.md](Web/WrapVault/writeup/writeup.md) · [krauq](Web/WrapVault/writeup/krauq.md) | — | [`http://127.0.0.1:6015`](Web/WrapVault/recreate) |

## How to run a live challenge locally

```sh
# example: Chainvote (nc service)
cd "Crypto/Chainvote/recreate/server"
socat -T600 TCP-LISTEN:6003,reuseaddr,fork EXEC:"python3 -u chall.py"
nc 127.0.0.1 6003            # in another shell

# example: a Web stack
cd "Web/WrapVault/recreate" && docker compose up --build   # -> :6015
```

Every recreation folder has its own `README.md` with the exact command, the port and (for most)
an end-to-end solver in `solve/`. The full list is in [recreate/README.md](recreate/README.md).

Offline challenges need nothing but their handout: `cd` into the challenge folder and use `files/`.
(Where a krauq writeup says `attachments/...`, that path is `files/...` here — the generated
writeups already use the `files/` spelling.)
