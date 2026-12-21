# Recreation note — NO HO HO

**Original endpoint:** `nc 136.71.32.116 6005`

**Status:** recreated. See [`README.md`](README.md) for setup and `server/`
for the runnable terminal service.

No server source shipped with the challenge, so this is a faithful black-box
rebuild from the description: an interactive smart-lock terminal where the
6-digit PIN is split across three "system files" and a 3-attempt lockout guards
the unlock. The real flag was server-side; a placeholder is used (set `FLAG`).
Both the 3-attempt lockout and the PIN-recovery solve were verified end-to-end.

See the challenge description at `../description.md` for the original text.
