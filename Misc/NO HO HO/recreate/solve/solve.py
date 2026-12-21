#!/usr/bin/env python3
"""Solve the local NO HO HO smart-lock: read the clue files, derive the PIN, unlock.

Usage: python3 solve.py [host] [port]
"""
import re
import socket
import sys
import time

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 6005

s = socket.create_connection((host, port), timeout=10)
s.settimeout(3)
buf = b""


def fill(timeout=3):
    """Read whatever is available for up to timeout seconds."""
    global buf
    s.settimeout(timeout)
    end = time.time() + timeout
    while time.time() < end:
        try:
            d = s.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
    out = buf.decode("utf-8", "replace")
    buf = b""
    return out


def cmd(c, wait=0.4):
    s.sendall((c + "\n").encode())
    time.sleep(wait)
    return fill(1.5)


banner = fill(1.0)
print(banner.strip())

note = cmd("cat /home/santa/notes.txt")
secret = cmd("cat /home/santa/.secret")
log = cmd("cat /var/log/chimney.log")
print(note.strip())
print(secret.strip())
print(log.strip())

a = re.search(r"digits: (\d{2})", note).group(1)
b = re.search(r"middle-pair=(\d{2})", secret).group(1)
c = re.search(r"tail fragment = (\d{2})", log).group(1)
pin = a + b + c
print(f"[*] recovered PIN: {pin}")

s.sendall(f"unlock {pin}\n".encode())
time.sleep(0.5)
print(fill(3).strip())
