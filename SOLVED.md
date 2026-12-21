# BackDoorCTF 2026 — solve status for team "I love Jo Ann"

Source platform: <https://backdoor.infoseciitr.in> · Team id 802 · User id 1646

- **Total challenges:** 30
- **Solved by this team:** 4
- **Score:** 710

| ID | Challenge | Category | Points | Solved at (UTC) | Writeup |
|---:|---|---|---:|---|---|
| 33 | Welcome | Misc | 100 | 2026-12-19 12:08:39 | [writeup](Misc/Welcome/writeup/writeup.md) |
| 21 | Muscleman | Pwn | 100 | 2026-12-19 12:36:50 | [writeup](Pwn/Muscleman/writeup/writeup.md) |
| 13 | Chronicle | Pwn | 271 | 2026-12-19 13:00:01 | [writeup](Pwn/Chronicle/writeup/writeup.md) |
| 18 | Chainvote | Crypto | 239 | 2026-12-20 04:01:05 | [writeup](Crypto/Chainvote/writeup/writeup.md) |

## Notes

- Solve status was read from `GET /api/v1/challenges` (`solved_by_me`) and confirmed via `GET /api/v1/users/me/solves`.
- **Chainvote's literal flag was captured from the live service** and is recorded in its [writeup](Crypto/Chainvote/writeup/writeup.md): `flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}`. For the other solved challenges, CTFd does not expose submitted flags on any non-admin endpoint (verified: `/api/v1/users/me/solves`, `/me/fails`, `/me/submissions`, `/challenges/<id>/solves`, `/users/<id>/submissions?challenge_id=`), so recover their literal values from your own submission history in the CTFd web UI (Challenge → Submissions → reveal).
- Writeups document the vulnerability and exploitation method derived from the shipped source/binaries.
- In addition to the 4 solved writeups, the six **Web** writeups from [miauzxw/backdoorctf-2026](https://github.com/miauzxw/backdoorctf-2026) are included under `Web/<challenge>/writeup/` (with screenshots): Cache Out!, Clearloom, Formforge, Gift Wrapper, SnipStash, WrapVault.
- **All 29 writeups from [ctf.krauq.com/backdoorctf-2026](https://ctf.krauq.com/backdoorctf-2026) are now integrated** as well (`writeup/writeup.md`, or `writeup/krauq.md` where this archive already had a writeup for that challenge). [WRITEUPS.md](WRITEUPS.md) indexes every challenge against its writeup(s), handout and local instance.
- Offline recreations now live **inside each challenge folder** at `<category>/<challenge>/recreate/`; the top-level [`recreate/`](recreate/README.md) is an index. All 16 live-service challenges are covered, including locally rebuilt instances for the black-box Web challenges (Cache Out!, SnipStash, WrapVault) and the three black-box `nc` services (NO HO HO, Silicon Wrapped, Your Year in Fraud) that had no server source in the handout. Your Year in Fraud ships the genuine `ezkl` binary + full circuit (extracted from the LFS-tracked handout zip at setup) so `ezkl verify` is real.
