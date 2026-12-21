# BackDoor CTF 2026 — challenge archive

Source: <https://backdoor.infoseciitr.in> · Challenges: **30** · Files: **21**

> The GitHub repository `Fly-Tan/BackDoor-CTF-2026` was empty, so all challenges were pulled directly from the CTFd API with the provided token.

Each challenge folder contains `description.md` and a `files/` subfolder with every provided attachment. Connection info and service URLs are recorded in the description.

## Crypto (6)

| Challenge | Points | Solves | Files | Connection |
|---|---:|---:|---:|---|
| [Chainvote](Crypto/Chainvote/description.md) | 239 | 365 | 1 | nc 136.71.32.116 6003 |
| [matcha, mistki & marx](Crypto/matcha, mistki & marx/description.md) | 489 | 76 | 1 | nc 136.71.32.116 6009 |
| [Non-Aligned Resonance](Crypto/Non-Aligned Resonance/description.md) | 410 | 215 | 1 | — |
| [Silicon Wrapped](Crypto/Silicon Wrapped/description.md) | 452 | 157 | 1 | nc 136.71.32.116 6006 |
| [unWrapped](Crypto/unWrapped/description.md) | 494 | 59 | 1 | http://136.71.32.116:6010/ |
| [Your Year in Fraud](Crypto/Your Year in Fraud/description.md) | 467 | 132 | 1 | nc 136.71.32.116 6001 |

## Forensics (3)

| Challenge | Points | Solves | Files | Connection |
|---|---:|---:|---:|---|
| [Dead Ringer 1](Forensics/Dead Ringer 1/description.md) | 492 | 68 | 0 | — |
| [Dead Ringer 2](Forensics/Dead Ringer 2/description.md) | 499 | 31 | 0 | — |
| [Up to Date](Forensics/Up to Date/description.md) | 435 | 183 | 0 | — |

## Misc (7)

| Challenge | Points | Solves | Files | Connection |
|---|---:|---:|---:|---|
| [couch potato](Misc/couch potato/description.md) | 100 | 520 | 1 | — |
| [Dependency Hell](Misc/Dependency Hell/description.md) | 224 | 375 | 1 | — |
| [Drinks](Misc/Drinks/description.md) | 477 | 111 | 1 | — |
| [Nameplate](Misc/Nameplate/description.md) | 480 | 104 | 0 | — |
| [NO HO HO](Misc/NO HO HO/description.md) | 439 | 178 | 0 | nc 136.71.32.116 6005 |
| [Out of Scope](Misc/Out of Scope/description.md) | 391 | 236 | 1 | — |
| [Welcome](Misc/Welcome/description.md) | 100 | 969 | 0 | — |

## Pwn (4)

| Challenge | Points | Solves | Files | Connection |
|---|---:|---:|---:|---|
| [Chronicle](Pwn/Chronicle/description.md) | 271 | 342 | 1 | nc 136.71.32.116 6025 |
| [Muscleman](Pwn/Muscleman/description.md) | 100 | 475 | 1 | nc 136.71.32.116 6028 |
| [sstvDecoder](Pwn/sstvDecoder/description.md) | 468 | 129 | 1 | nc 136.71.32.116 6023 |
| [waypoint](Pwn/waypoint/description.md) | 445 | 169 | 1 | nc 136.71.32.116 6026 |

## Rev (4)

| Challenge | Points | Solves | Files | Connection |
|---|---:|---:|---:|---|
| [fun-n-games](Rev/fun-n-games/description.md) | 338 | 288 | 1 | — |
| [Real Mario](Rev/Real Mario/description.md) | 456 | 151 | 1 | — |
| [tetris](Rev/tetris/description.md) | 250 | 357 | 1 | — |
| [Understand The Flow](Rev/Understand The Flow/description.md) | 413 | 211 | 1 | — |

## Web (6)

| Challenge | Points | Solves | Files | Connection |
|---|---:|---:|---:|---|
| [Cache Out!](Web/Cache Out!/description.md) | 493 | 63 | 0 | http://136.71.2.216:6014 |
| [Clearloom](Web/Clearloom/description.md) | 452 | 157 | 1 | http://136.71.2.216:7000/ |
| [Formforge](Web/Formforge/description.md) | 400 | 227 | 1 | http://136.71.2.216:6011/ |
| [Gift Wrapper](Web/Gift Wrapper/description.md) | 484 | 91 | 1 | — |
| [SnipStash](Web/SnipStash/description.md) | 473 | 119 | 0 | http://136.71.2.216:6017/ |
| [WrapVault](Web/WrapVault/description.md) | 474 | 116 | 0 | http://136.71.2.216:6015 |

---

## Solve status & addenda (team "I love Jo Ann")

- [SOLVED.md](SOLVED.md) — 4/30 challenges solved (score 710), with writeups and timestamps.
- [WRITEUPS.md](WRITEUPS.md) — **index of every challenge** with its writeup(s), handout, local instance and how to start it.

### Writeups (all 30 challenges covered)

Writeups live in `<category>/<challenge>/writeup/`:

| Source | Coverage | File |
|---|---|---|
| [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) | all 29 challenges that site covers | `writeup/writeup.md` (or `writeup/krauq.md` where a second writeup exists) |
| this team ("I love Jo Ann") | Welcome, Muscleman, Chronicle, Chainvote + NO HO HO analysis | `writeup/writeup.md` |
| [miauzxw/backdoorctf-2026](https://github.com/miauzxw/backdoorctf-2026) | the 6 Web challenges (with screenshots) | `writeup/writeup.md` |

Every imported krauq writeup starts with a header block that maps the text onto this archive:
the handout path (`files/…` — the original said `attachments/…`), the local instance address
(`127.0.0.1:<port>`), the command to start it, and a reminder to swap the dead `136.71.x.x`
host in the exploit scripts for localhost. So the flow is: `cd <Category>/<Challenge>`, start
`recreate/` if the challenge had a live service, then follow the writeup.

- Local recreations of **all 16 live-service challenges** live inside each challenge folder at `<category>/<challenge>/recreate/` (see the [recreation index](recreate/README.md)). This includes locally rebuilt black-box Web instances and the three black-box `nc` services (NO HO HO, Silicon Wrapped, Your Year in Fraud), each with a runnable server and an end-to-end solver. The zkML oracle ships the genuine `ezkl` binary + full circuit for real verification.

> Note: exact flag strings are not recoverable from CTFd's public/user API or the handouts (flags were server-side and the services are offline). Recover literal values from your own CTFd submission history.
