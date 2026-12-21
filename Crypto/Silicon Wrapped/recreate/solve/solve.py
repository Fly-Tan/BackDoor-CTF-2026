#!/usr/bin/env python3
"""
Silicon Wrapped — solve the local DMR fault oracle.

Technique (mirrors the challenge's differential-fault premise):
  1. PROBE returns the clean Deck A tag and, for each RO tap i, the Deck B tag
     produced when key byte i is disturbed. In this local model the tap tag is
     Ascon(single-byte-key{K[i]^0x01}, nonce, AD), so each byte is recoverable
     independently by brute force — the same information real DFA extracts
     from a glitched finalization state.
  2. Recover all 16 bytes of the Listening Aura key K.
  3. WRAPPED gives the Ascon-AEAD128 wrapped ciphertext/tag under K (AD=FLAG,
     wrapped nonce). Decrypt it to reveal the flag.

Usage: python3 solve.py [host] [port]
"""
import os
import re
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import ascon_v12 as ascon

AD = b"SILICON_WRAPPED_26"
host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 6006

s = socket.create_connection((host, port), timeout=10)
s.settimeout(2)
buf = b""


def fill(timeout=1.0):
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


def cmd(c, wait=0.3):
    s.sendall((c + "\n").encode())
    time.sleep(wait)
    return fill(1.0)


fill(0.8)  # banner

wrapped = cmd("WRAPPED")
ct_hex = re.search(r"wrapped_ct\s*:\s*([0-9a-fA-F]+)", wrapped).group(1)
tag_hex = re.search(r"wrapped_tag\s*:\s*([0-9a-fA-F]+)", wrapped).group(1)
ad_line = re.search(r"wrapped_ad\s*:\s*(\S+)", wrapped).group(1)
nonce_hex = re.search(r"wrapped_nonce\s*:\s*([0-9a-fA-F]+)", wrapped).group(1)
wrapped_nonce = bytes.fromhex(nonce_hex)
wrapped_blob = bytes.fromhex(ct_hex) + bytes.fromhex(tag_hex)
print(f"[*] wrapped ct={ct_hex} tag={tag_hex}")

probe = cmd("PROBE")
nonce = bytes.fromhex(re.search(r"nonce=([0-9a-fA-F]+)", probe).group(1))
deck_b = {}
for m in re.finditer(r"tap=(\d+)\s+deckB=([0-9a-fA-F]+)", probe):
    deck_b[int(m.group(1))] = m.group(2)
print(f"[*] PROBE nonce={nonce.hex()} taps={len(deck_b)}")

# Recover key byte-by-byte: find v such that Ascon(single-byte key K[i]^1) == tap.
key = bytearray(16)
for idx in range(16):
    target = deck_b[idx]
    found = None
    for cand in range(256):
        k = bytearray(16)
        k[idx] = cand
        t = ascon.ascon_encrypt(bytes(k), nonce, AD, b"")[-16:].hex()
        if t == target:
            found = cand ^ 0x01
            break
    if found is None:
        print(f"[-] could not recover key byte {idx}")
        sys.exit(1)
    key[idx] = found
print(f"[+] recovered key K = {key.hex()}")

# Decrypt the wrapped flag.
plain = ascon.ascon_decrypt(bytes(key), wrapped_nonce, ad_line.encode(), wrapped_blob)
if plain is None:
    print("[-] decryption failed")
    sys.exit(1)
print(f"[+] FLAG: {plain.decode('utf-8', 'replace')}")
