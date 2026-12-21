# NO HO HO — local recreation

Faithful black-box rebuild of the `nc 136.71.32.116 6005` smart-lock terminal.
No server source shipped with the challenge, so this is reconstructed from the
description: inspect the "system files" to recover a 6-digit PIN, then unlock
the chimney under a 3-attempt lockout. The real flag was server-side; a
placeholder is used.

## Run

```sh
cd server
python3 server.py                                   # 127.0.0.1:6005 (random PIN)
PIN=123456 FLAG='flag{...}' python3 server.py       # fixed PIN for testing
HOST=0.0.0.0 python3 server.py
# or: socat -T600 TCP-LISTEN:6005,reuseaddr,fork EXEC:"python3 -u server.py"
```

## Interface

```
help              show commands
ls [path]         list a directory (use `ls -a`? no — hidden files are listed too)
cat <file>        read a file
cd <dir>          change directory
unlock <6-digit>  attempt the PIN (3 wrong attempts -> lockout)
status            show attempts left
quit              disconnect
```

The PIN is split across three files:

- `/home/santa/notes.txt` — first two digits
- `/home/santa/.secret` — middle two digits
- `/var/log/chimney.log` — last two digits

`ls` lists hidden files (dotfiles) so the puzzle is discoverable.

## Solve

```sh
cd solve
python3 solve.py 127.0.0.1 6005
```

The solver reads the three clue files, extracts the digits, and unlocks —
printing the (placeholder) flag.

## Notes

- Set `PIN` to a 6-digit value for a deterministic instance; otherwise a fresh
  random PIN is generated per server start. Set `FLAG` to your own value.
