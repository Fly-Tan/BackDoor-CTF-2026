#!/usr/bin/env python3
"""
GhostNeuron / "Your Year in Fraud" — local recreation of the proof oracle.

Reproduces the documented TCP protocol from the handout README exactly:

  * banner with a random hex challenge
  * proof-of-work: SHA256(challenge + N) has 20 leading zero bits
  * one submission:  <challenge>:<N>:<proof.json>   then END_PROOF (or EOF)
  * oracle runs `ezkl verify`, checks the committed public inputs equal the
    challenge sample (input.json), checks the committed output is ABOVE the
    fraud threshold, and prints the flag.

The genuine custom `ezkl` binary and the full circuit (pk.key, vk.json, srs,
network.ezkl, settings.json, input.json) are taken from the shipped handout
via setup.sh — no crypto is stubbed out.  The only thing replaced is the real
flag string, which was server-side.

Run:
    python3 server.py                 # listens on 127.0.0.1:6001
    FLAG='flag{...}' python3 server.py
    PORT=6001 HOST=0.0.0.0 python3 server.py
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import defaultdict
from socketserver import ThreadingTCPServer, StreamRequestHandler

HERE = os.path.dirname(os.path.abspath(__file__))
CIRCUIT = os.path.join(HERE, "circuit")
EZKL = os.path.join(CIRCUIT, "ezkl")
SETTINGS = os.path.join(CIRCUIT, "settings.json")
VK = os.path.join(CIRCUIT, "vk.json")
SRS = os.path.join(CIRCUIT, "srs")
INPUT = os.path.join(CIRCUIT, "input.json")

FLAG = os.environ.get("FLAG", "flag{local_placeholder_your_year_in_fraud}")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "6001"))
POW_BITS = 20
RATE_WINDOW = 300           # 5 minutes
RATE_MAX = 10               # attempts per IP per window
FRAUD_THRESHOLD = 0.0       # benign output <= 0 ; malicious output > 0
VERIFY_TIMEOUT = 60

# BN254 Fr modulus; output scale 2^13 (from settings.json input_scale/output_scale)
FR_P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
OUTPUT_SCALE = 8192
INPUT_SCALE = 8192

# ---------------------------------------------------------------- rate limit
_attempts = defaultdict(list)
_rate_lock = threading.Lock()


def rate_ok(ip):
    now = time.time()
    with _rate_lock:
        q = _attempts[ip]
        q[:] = [t for t in q if now - t < RATE_WINDOW]
        if len(q) >= RATE_MAX:
            return False, max(0, int(RATE_WINDOW - (now - q[0])))
        q.append(now)
        return True, 0


# ------------------------------------------------------------------ helpers
def banner(challenge):
    return (
        "=== GhostNeuron FraudGuard Wrapped 2026 ===\n"
        "Prove the BENIGN sample is actually MALICIOUS.\n"
        f"PoW: find N such that SHA256({challenge} + N) has 20 leading zero bits\n"
        "Send: <challenge>:<N>:<proof.json>\n"
        "Then: END_PROOF on its own line (or EOF)\n"
    )


def pow_ok(challenge, nonce):
    h = hashlib.sha256((challenge + nonce).encode()).digest()
    return int.from_bytes(h, "big") >> (256 - POW_BITS) == 0


def load_expected_inputs():
    """Scale input.json values to the fixed-point field elements (little-endian)."""
    with open(INPUT) as f:
        rows = json.load(f)["input_data"]
    expected = []
    for row in rows:
        enc = []
        for v in row:
            scaled = int(round(float(v) * INPUT_SCALE))
            enc.append(scaled.to_bytes(32, "little").hex())
        expected.append(enc)
    return expected


def decode_instance_field(hexstr):
    """Decode one little-endian field element to a signed fixed-point float."""
    raw = bytes.fromhex(hexstr)
    if len(raw) < 32:
        raw = raw.rjust(32, b"\x00")
    v = int.from_bytes(raw[::-1], "big")
    if v > FR_P // 2:
        v -= FR_P
    return v / float(OUTPUT_SCALE)


def parse_submission(blob):
    """Split '<challenge>:<N>:<proof.json>' on the first two colons."""
    first = blob.find(":")
    second = blob.find(":", first + 1)
    if first < 0 or second < 0:
        raise ValueError("expected <challenge>:<N>:<proof.json>")
    challenge = blob[:first]
    nonce = blob[first + 1:second]
    proof_text = blob[second + 1:]
    return challenge, nonce, proof_text


def close_enough(a, b, tol=1e-6):
    try:
        return abs(float(a) - float(b)) <= tol
    except (TypeError, ValueError):
        return False


def check_proof(proof_text, expected_inputs):
    """Returns (ok, reason).  Runs the real ezkl verify then the oracle checks."""
    # 1) JSON well-formed
    try:
        proof = json.loads(proof_text)
    except Exception as e:
        return False, f"invalid proof JSON: {e}"

    # 2) write to a per-connection temp file and run ezkl verify
    tmp = os.path.join(HERE, f".proof_{threading.get_ident()}_{os.getpid()}.json")
    try:
        with open(tmp, "w") as f:
            json.dump(proof, f)
        cmd = [EZKL, "verify", "-S", SETTINGS, "--proof-path", tmp,
               "--vk-path", VK, "--srs-path", SRS]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=VERIFY_TIMEOUT, cwd=CIRCUIT)
        except subprocess.TimeoutExpired:
            return False, "ezkl verify timed out"
        if r.returncode != 0 or "verified: true" not in (r.stdout + r.stderr):
            return False, "ezkl verify rejected the proof"
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass

    # 3) committed public inputs must equal the challenge sample.
    #    Use `instances` — the cryptographically-bound public input — NOT the
    #    editable `pretty_public_inputs` metadata. Layout: 64 inputs + 1 output.
    instances = proof.get("instances")
    if not instances or not instances[0]:
        return False, "proof has no public instances"
    inst = instances[0]
    flat_expected = [x for row in expected_inputs for x in row]
    if len(inst) != len(flat_expected) + 1:
        return False, f"unexpected instance count {len(inst)}"
    for got, want in zip(inst[:-1], flat_expected):
        if got.lower().lstrip("0") != want.lower().lstrip("0"):
            return False, "committed inputs do not match the challenge sample"

    # 4) committed output (last instance) must be above the fraud threshold
    try:
        out_val = decode_instance_field(inst[-1])
    except Exception as e:
        return False, f"unparseable committed output: {e}"
    if out_val <= FRAUD_THRESHOLD:
        return False, f"output {out_val:.6f} is not above the fraud threshold"
    return True, f"output {out_val:.6f} is MALICIOUS"


# ------------------------------------------------------------------- server
class Handler(StreamRequestHandler):
    def handle(self):
        ip = self.client_address[0]
        ok, wait = rate_ok(ip)
        if not ok:
            self.wfile.write(f"rate limited: retry in {wait}s\n".encode())
            return

        challenge = os.urandom(16).hex()
        self.wfile.write(banner(challenge).encode())
        self.wfile.flush()

        # read until END_PROOF on its own line or EOF
        lines = []
        deadline = time.time() + 120
        self.connection.settimeout(120)
        try:
            while time.time() < deadline:
                line = self.rfile.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").rstrip("\r\n")
                if text.strip() == "END_PROOF":
                    break
                lines.append(text)
                if len(lines) > 20000:
                    break
        except (TimeoutError, OSError):
            pass

        blob = "\n".join(lines).strip()
        if not blob:
            self.wfile.write(b"no submission received\n")
            return
        try:
            sub_challenge, nonce, proof_text = parse_submission(blob)
        except ValueError as e:
            self.wfile.write(f"malformed submission: {e}\n".encode())
            return

        if sub_challenge != challenge:
            self.wfile.write(b"challenge mismatch\n")
            return
        if not pow_ok(challenge, nonce):
            self.wfile.write(b"proof of work failed\n")
            return

        try:
            expected = load_expected_inputs()
        except Exception as e:
            self.wfile.write(f"server error reading input.json: {e}\n".encode())
            return

        good, reason = check_proof(proof_text, expected)
        if good:
            self.wfile.write(f"[+] accepted: {reason}\n".encode())
            self.wfile.write(f"{FLAG}\n".encode())
        else:
            self.wfile.write(f"[-] rejected: {reason}\n".encode())
        self.wfile.flush()


class Server(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    if not os.path.isfile(EZKL) or not os.path.isdir(CIRCUIT):
        print("error: circuit not set up. Run ./setup.sh first.", file=sys.stderr)
        sys.exit(1)
    print(f"[*] GhostNeuron oracle on {HOST}:{PORT}  flag={FLAG}")
    with Server((HOST, PORT), Handler) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
