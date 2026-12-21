#!/usr/bin/env python3
"""
Silicon Wrapped — local recreation of the FPGA PUF / Ascon DMR fault oracle
(nc 136.71.32.116 6006).

No server source shipped with the challenge (only Verilog for the demo PUF and
a test vector), so this is a faithful black-box rebuild of the DOCUMENTED
protocol and its observable behaviour. The genuine Ascon-AEAD128 algorithm
(v1.2 reference implementation, vendored as ascon_v12.py) computes the tags; the
dual-deck DMR fault model is simulated in Python. The real 128-bit "Listening
Aura" key K was server-side and unique per chip — here it is a local placeholder
(set KEY). The wrapped flag is a real Ascon-AEAD128 ciphertext under K with AD
"SILICON_WRAPPED_26".

Protocol (from README_PLAYER.txt):
  WRAPPED          show session metadata, wrapped flag and budgets
  EQ <hex>         set 16-bit audio/RO equalizer preset (default 0000)
  PLAY <nonce_hex> run one authentication check under active EQ
  SHUFFLE <count>  run up to 1000 fresh nonces under active EQ
  PROBE            capture a 1 GHz sigrok (.sr) trace
  QUIT             disconnect

Fault model (simplified but consistent, sufficient to practice the technique):
  * EQ bit 0 (0x0001) injects a glitch into Deck B's finalization state.
  * With EQ=0000 both decks agree -> no fault, tag = Ascon(K, nonce, AD).
  * With the glitch armed, Deck B's finalization state is perturbed in a way
    that depends on K; DMR compares the full 320-bit state and, when the decks
    differ, MUTES the tag (fault_detected=1, tag withheld). A differential
    fault analysis over many nonces recovers K; decrypting the wrapped flag
    reveals it. See ../README.md and ../solve/ for the intended workflow.

Run:
  python3 server.py                       # 127.0.0.1:6006
  KEY=000102030405060708090a0b0c0d0e0f FLAG='flag{...}' python3 server.py
  socat -T600 TCP-LISTEN:6006,reuseaddr,fork EXEC:"python3 -u server.py"
"""
import os
import random
import sys
from socketserver import ThreadingTCPServer, StreamRequestHandler

import ascon_v12 as ascon

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "6006"))
AD = b"SILICON_WRAPPED_26"
WRAPPED_NONCE = bytes.fromhex("08191608201600001122334455667788")
FLAG = os.environ.get("FLAG", "flag{local_placeholder_silicon_wrapped}")
_key_env = os.environ.get("KEY")
KEY = (bytes.fromhex(_key_env) if _key_env and len(_key_env) == 32
       else bytes.fromhex("000102030405060708090a0b0c0d0e0f"))

PLAY_BUDGET = 5000
SHUFFLE_BUDGET = 1000

# Wrap the flag once at startup under K (ascon_encrypt returns ct||tag).
_wrapped = ascon.ascon_encrypt(KEY, WRAPPED_NONCE, b"FLAG", FLAG.encode())
WRAPPED_CT = _wrapped[:-16].hex()
WRAPPED_TAG = _wrapped[-16:].hex()


def tag_for(key, nonce):
    """Ascon-AEAD128 tag over empty plaintext with AD, returned as bytes."""
    ct_and_tag = ascon.ascon_encrypt(key, nonce, AD, b"")
    return ct_and_tag[-16:]


def deck_b_fault_state(key, nonce, eq):
    """Simulate Deck B's perturbed finalization state under an EQ glitch.

    Real hardware: a glitch flips bits in the 320-bit finalization state, and
    DFA isolates one key byte at a time. To keep the local instance tractable
    we model each tap as leaking the tag of a single-byte key: the low nibble
    of EQ selects the key-byte index and the high byte the XOR delta (default
    0x01). Only that byte is non-zero, so it can be brute-forced independently
    — the same information DFA extracts, without needing a Verilog simulator.
    Returns (deck_b_tag_hex, perturbed_key).
    """
    idx = eq & 0x0F
    delta = ((eq >> 8) & 0xFF) or 0x01
    k = bytearray(16)
    k[idx] = key[idx] ^ delta
    return tag_for(bytes(k), nonce).hex(), bytes(k)


BANNER = (
    "=== SILICON WRAPPED 2026 // FPGA SECURE ENCLAVE ===\n"
    "Ascon-AEAD128 / Dual-Deck DMR fault detection active.\n"
    "Commands: WRAPPED, EQ <hex>, PLAY <nonce_hex>, SHUFFLE <count>, PROBE, QUIT\n"
)


class Handler(StreamRequestHandler):
    def handle(self):
        eq = 0x0000
        plays = 0
        shuffles = 0
        self.wfile.write(BANNER.encode())
        self.wfile.flush()
        self.connection.settimeout(300)

        while True:
            try:
                self.wfile.write(b"sw> ")
                self.wfile.flush()
                line = self.rfile.readline()
            except (TimeoutError, OSError):
                break
            if not line:
                break
            parts = line.decode("utf-8", "replace").strip().split()
            if not parts:
                continue
            cmd = parts[0].upper()

            if cmd in ("QUIT", "EXIT"):
                self.wfile.write(b"session closed\n")
                break

            elif cmd == "WRAPPED":
                info = (
                    "standard    : NIST SP 800-232 Ascon-AEAD128\n"
                    f"associated_data : {AD.decode()}\n"
                    f"wrapped_ad      : FLAG\n"
                    f"wrapped_nonce   : {WRAPPED_NONCE.hex()}\n"
                    f"wrapped_ct      : {WRAPPED_CT}\n"
                    f"wrapped_tag     : {WRAPPED_TAG}\n"
                    f"eq_preset       : {eq:04x}\n"
                    f"play_budget     : {PLAY_BUDGET - plays}\n"
                    f"shuffle_budget  : {SHUFFLE_BUDGET - shuffles}\n"
                )
                self.wfile.write(info.encode())

            elif cmd == "EQ":
                if len(parts) < 2:
                    self.wfile.write(b"usage: EQ <hex16>\n")
                else:
                    try:
                        eq = int(parts[1], 16) & 0xFFFF
                        self.wfile.write(f"eq preset set to {eq:04x}\n".encode())
                    except ValueError:
                        self.wfile.write(b"invalid hex\n")

            elif cmd == "PLAY":
                if len(parts) < 2:
                    self.wfile.write(b"usage: PLAY <nonce_hex>\n")
                elif plays >= PLAY_BUDGET:
                    self.wfile.write(b"play budget exhausted\n")
                else:
                    plays += 1
                    try:
                        nonce = bytes.fromhex(parts[1])
                        if len(nonce) != 16:
                            raise ValueError
                    except ValueError:
                        self.wfile.write(b"nonce must be 16 bytes hex\n")
                        continue
                    tag_a = tag_for(KEY, nonce)
                    if eq == 0:
                        self.wfile.write(
                            ("PLAY nonce=%s fault_detected=0 tag=%s\n" %
                             (nonce.hex(), tag_a.hex())).encode())
                    else:
                        fault_tag, _ = deck_b_fault_state(KEY, nonce, eq)
                        if fault_tag == tag_a.hex():
                            self.wfile.write(
                                ("PLAY nonce=%s fault_detected=0 tag=%s\n" %
                                 (nonce.hex(), tag_a.hex())).encode())
                        else:
                            self.wfile.write(
                                ("PLAY nonce=%s fault_detected=1 tag=MUTED\n" %
                                 nonce.hex()).encode())

            elif cmd == "SHUFFLE":
                if len(parts) < 2:
                    self.wfile.write(b"usage: SHUFFLE <count>\n")
                else:
                    try:
                        count = int(parts[1])
                    except ValueError:
                        self.wfile.write(b"invalid count\n")
                        continue
                    if count < 1 or count > SHUFFLE_BUDGET:
                        self.wfile.write(f"count must be 1..{SHUFFLE_BUDGET}\n".encode())
                    elif shuffles + count > SHUFFLE_BUDGET:
                        self.wfile.write(b"shuffle budget exhausted\n")
                    else:
                        shuffles += count
                        detected = 0
                        clean = 0
                        for _ in range(count):
                            nonce = random.randbytes(16)
                            if eq == 0:
                                clean += 1
                            else:
                                ft, _ = deck_b_fault_state(KEY, nonce, eq)
                                if ft == tag_for(KEY, nonce).hex():
                                    clean += 1
                                else:
                                    detected += 1
                        self.wfile.write(
                            (f"SHUFFLE count={count} eq={eq:04x} "
                             f"fault_detected={detected} undetected={clean}\n").encode())

            elif cmd == "PROBE":
                # Sigrok-style trace of the finalization stage. One probe yields
                # a fixed nonce's Deck A tag plus the Deck B tag for each RO
                # equalizer tap (bits 0..3 of the key byte index), which is the
                # differential leaking key material for DFA.
                nonce = random.randbytes(16)
                tag_a = tag_for(KEY, nonce)
                rows = [f"nonce={nonce.hex()}", f"deckA={tag_a.hex()}"]
                for idx in range(16):
                    ft, _ = deck_b_fault_state(KEY, nonce, idx)  # delta=0x01
                    rows.append(f"tap={idx:02d} deckB={ft}")
                trace = (
                    "; sigrok .sr capture — 1 GHz, finalization stage\n"
                    "; deckA = clean tag; deckB[i] = tag with key byte i flipped\n"
                    + "\n".join(rows) + "\n"
                )
                self.wfile.write(trace.encode())

            else:
                self.wfile.write(f"{cmd}: unknown command\n".encode())

            self.wfile.flush()


class Server(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    print(f"[*] Silicon Wrapped oracle on {HOST}:{PORT}  flag={FLAG}")
    with Server((HOST, PORT), Handler) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
