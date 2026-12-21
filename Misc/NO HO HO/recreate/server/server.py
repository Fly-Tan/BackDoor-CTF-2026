#!/usr/bin/env python3
"""
NO HO HO — local recreation of the smart-lock terminal (nc 136.71.32.116 6005).

The original challenge exposed an interactive terminal: inspect the "system
files" to recover a 6-digit access PIN, then unlock the chimney. Wrong PINs are
limited to 3 attempts before lockout; a correct PIN reveals the flag.

No server source shipped with the challenge, so this is a faithful black-box
rebuild from the description. The PIN is hidden across a few "system files" in
the virtual filesystem (a log, a config, and a hidden note) so the player has to
inspect them. The real flag was server-side; set FLAG to your own value.

Run:
    python3 server.py                       # 127.0.0.1:6005
    PIN=123456 FLAG='flag{...}' python3 server.py
    socat -T600 TCP-LISTEN:6005,reuseaddr,fork EXEC:"python3 -u server.py"
"""
import os
import random
import shlex
import sys
from socketserver import ThreadingTCPServer, StreamRequestHandler

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "6005"))
MAX_ATTEMPTS = 3
FLAG = os.environ.get("FLAG", "flag{local_placeholder_no_ho_ho}")

# PIN comes from env, or is generated per-server run. Clue files are derived
# from it so the puzzle is always solvable by inspection.
_env_pin = os.environ.get("PIN")
PIN = _env_pin if _env_pin and _env_pin.isdigit() and len(_env_pin) == 6 \
    else "".join(random.choice("0123456789") for _ in range(6))


def build_fs():
    """Return a virtual filesystem: path -> {type, content, perms}."""
    p = PIN
    fs = {
        "/": {"type": "dir", "content": ["home", "etc", "var", "README.txt"]},
        "/README.txt": {"type": "file", "content":
            "NORTH POLE SMART-CHIMNEY LOCK v2.6\n"
            "Three failed PIN attempts and the lockout engages.\n"
            "The access PIN is split across system files. Look around.\n"},
        "/home": {"type": "dir", "content": ["santa"]},
        "/home/santa": {"type": "dir", "content": ["notes.txt", ".secret"]},
        # first two digits in a personal note
        "/home/santa/notes.txt": {"type": "file", "content":
            "Dear diary,\n"
            "The chimney PIN starts with my lucky two digits: " + p[0:2] + ".\n"
            "I wrote the middle pair in the maintenance log.\n"
            "The final pair is in the hidden config (you'll need to list all files).\n"},
        # hidden file -> middle two digits
        "/home/santa/.secret": {"type": "file", "content":
            "middle-pair=" + p[2:4] + "\n"},
        "/etc": {"type": "dir", "content": ["smartlock.conf", "motd"]},
        "/etc/smartlock.conf": {"type": "file", "content":
            "# smart-chimney lock configuration\n"
            "lockout_attempts=3\n"
            "pin_scheme=split:note,hidden,log\n"
            "log_file=/var/log/chimney.log\n"
            "NOTE: final pair is written to the log at boot.\n"},
        "/etc/motd": {"type": "file", "content":
            "Ho ho ho. Do NOT brute force (3 attempts only). Read the files.\n"},
        "/var": {"type": "dir", "content": ["log"]},
        "/var/log": {"type": "dir", "content": ["chimney.log"]},
        # last two digits in the boot log
        "/var/log/chimney.log": {"type": "file", "content":
            "[boot] smartlock v2.6 init ok\n"
            "[boot] loading pin fragments...\n"
            "[boot] tail fragment = " + p[4:6] + "\n"
            "[boot] ready\n"},
    }
    return fs


BANNER = (
    "=========================================\n"
    "  NORTH POLE SMART-CHIMNEY LOCK  v2.6\n"
    "  3-attempt lockout  |  Santa's roof\n"
    "=========================================\n"
    "Type 'help' for commands.\n"
)

HELP = (
    "Commands:\n"
    "  help              show this help\n"
    "  ls [path]         list a directory\n"
    "  cat <file>        read a file\n"
    "  unlock <6-digit>  attempt the access PIN\n"
    "  status            show lock status / attempts left\n"
    "  quit              disconnect\n"
)


def resolve(cwd, arg):
    if arg == "" or arg == ".":
        return cwd
    if arg.startswith("/"):
        path = arg
    else:
        path = (cwd.rstrip("/") + "/" + arg)
    # normalize
    parts = []
    for seg in path.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/" + "/".join(parts)


class Handler(StreamRequestHandler):
    def handle(self):
        fs = build_fs()
        cwd = "/"
        attempts = 0
        locked = False
        self.wfile.write(BANNER.encode())
        self.wfile.flush()

        self.connection.settimeout(300)
        while True:
            try:
                self.wfile.write(f"{cwd}$ ".encode())
                self.wfile.flush()
                line = self.rfile.readline()
            except (TimeoutError, OSError):
                break
            if not line:
                break
            line = line.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                argv = shlex.split(line)
            except ValueError:
                self.wfile.write(b"parse error\n")
                continue
            cmd = argv[0].lower()

            if cmd in ("quit", "exit"):
                self.wfile.write(b"Bye.\n")
                break

            elif cmd == "help":
                self.wfile.write(HELP.encode())

            elif cmd == "status":
                state = "LOCKED" if locked else "armed"
                self.wfile.write(f"state={state} attempts_left={MAX_ATTEMPTS-attempts}\n".encode())

            elif cmd == "ls":
                arg = argv[1] if len(argv) > 1 else "."
                path = resolve(cwd, arg)
                node = fs.get(path)
                if not node:
                    self.wfile.write(f"ls: {arg}: No such file or directory\n".encode())
                elif node["type"] == "dir":
                    self.wfile.write("  ".join(node["content"]).encode() + b"\n")
                else:
                    self.wfile.write((arg + "\n").encode())

            elif cmd == "cat":
                if len(argv) < 2:
                    self.wfile.write(b"cat: missing operand\n")
                    continue
                path = resolve(cwd, argv[1])
                node = fs.get(path)
                if not node or node["type"] != "file":
                    self.wfile.write(f"cat: {argv[1]}: No such file\n".encode())
                else:
                    self.wfile.write(node["content"].encode() + b"\n")

            elif cmd == "cd":
                arg = argv[1] if len(argv) > 1 else "/"
                path = resolve(cwd, arg)
                node = fs.get(path)
                if not node or node["type"] != "dir":
                    self.wfile.write(f"cd: {arg}: Not a directory\n".encode())
                else:
                    cwd = path

            elif cmd == "unlock":
                if locked:
                    self.wfile.write(b"LOCKOUT: too many failed attempts. Reconnect to reset.\n")
                    continue
                if len(argv) < 2 or not argv[1].isdigit() or len(argv[1]) != 6:
                    self.wfile.write(b"usage: unlock <6-digit PIN>\n")
                    continue
                guess = argv[1]
                if guess == PIN:
                    self.wfile.write(b"[*] PIN accepted. Chimney unlocked!\n")
                    self.wfile.write((FLAG + "\n").encode())
                    self.wfile.flush()
                    break
                else:
                    attempts += 1
                    left = MAX_ATTEMPTS - attempts
                    if left <= 0:
                        locked = True
                        self.wfile.write(b"[-] Incorrect PIN. LOCKOUT engaged.\n")
                    else:
                        self.wfile.write(f"[-] Incorrect PIN. {left} attempt(s) left.\n".encode())

            else:
                self.wfile.write(f"{cmd}: command not found\n".encode())

            self.wfile.flush()


class Server(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    print(f"[*] NO HO HO smart-lock on {HOST}:{PORT}  PIN={'env' if _env_pin else 'random'}"
          f"={'*'*6 if not _env_pin else PIN}  flag={FLAG}")
    with Server((HOST, PORT), Handler) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
