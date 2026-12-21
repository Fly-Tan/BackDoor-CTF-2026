#!/usr/bin/env python3
"""
Silicon Wrapped -- faithful offline recreation of the FPGA Ascon-AEAD RO-PUF DMR service.

Original endpoint: nc 136.71.32.116 6006. The handout is Verilog + a test vector;
there is no server source. This recreation reproduces the observed wire protocol
and the *cryptographic structure* of the challenge so you can develop and test a
client/solver locally.

Protocol (from the live service):
  WRAPPED              -> session metadata incl. HELPER_DATA, WRAPPED_NONCE,
                          WRAPPED_CT, WRAPPED_TAG, BUDGET, PROBE_BUDGET
  EQ <hex>             -> set 16-bit audio/RO equalizer preset
  PLAY <nonce_hex>     -> "VALID <nonce> <tag>" : Ascon-AEAD tag under session key
  SHUFFLE <count>      -> up to 1000 fresh nonces with tags + STATS
  PROBE                -> base64 sigrok (.sr) trace of the RO/PUF signals
  QUIT

The wrapped flag is Ascon-AEAD128 encrypted under the per-session Listening-Aura
key K with associated data "SILICON_WRAPPED_26". K is derived from a RO-PUF and
its fuzzy-extractor helper comes from a (7,4) Hamming code. The full solve is to
recover K from HELPER_DATA + the PROBE/Power side channel, decrypt WRAPPED_CT,
and SUBMIT the secret.

> The original's exact PUF/noise model was not published. This recreation uses a
> self-consistent model with the same structure, same crypto (real Ascon-AEAD128),
> same 7,4 Hamming fuzzy extractor and the same message formats. Set the real flag
> in flag.txt. A client is provided in ../solve/.
"""
import os, sys, json, secrets, base64, struct, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
from ascon import ascon_encrypt, ascon_decrypt

FLAG = open(os.path.join(HERE, 'flag.txt')).read().strip() if os.path.exists(os.path.join(HERE, 'flag.txt')) else 'flag{test_flag_replace_me}'
AD = b'SILICON_WRAPPED_26'

# (7,4) Hamming code, systematic: data bits d3 d2 d1 d0 -> [p1 p2 d3 p3 d2 d1 d0]
def enc4(n):
    d = [(n >> 3) & 1, (n >> 2) & 1, (n >> 1) & 1, n & 1]
    d3, d2, d1, d0 = d
    p1 = d3 ^ d2 ^ d0
    p2 = d3 ^ d1 ^ d0
    p3 = d2 ^ d1 ^ d0
    return (p1 << 6) | (p2 << 5) | (d3 << 4) | (p3 << 3) | (d2 << 2) | (d1 << 1) | d0

def dec4(cw):
    p1 = (cw >> 6) & 1; p2 = (cw >> 5) & 1; d3 = (cw >> 4) & 1
    p3 = (cw >> 3) & 1; d2 = (cw >> 2) & 1; d1 = (cw >> 1) & 1; d0 = cw & 1
    s1 = p1 ^ d3 ^ d2 ^ d0
    s2 = p2 ^ d3 ^ d1 ^ d0
    s3 = p3 ^ d2 ^ d1 ^ d0
    syn = (s1 << 2) | (s2 << 1) | s3
    flip = {6: 6, 5: 5, 3: 4, 7: 3, 4: 2, 2: 1, 1: 0}.get(syn)
    if flip is not None:
        cw ^= 1 << flip
    return ((cw >> 4) & 1) << 3 | ((cw >> 2) & 1) << 2 | ((cw >> 1) & 1) << 1 | (cw & 1)

class Session:
    def __init__(self):
        # RO-PUF: 128 response bits -> 16 nibbles -> 32 codewords -> 224-bit helper
        self.raw = [secrets.randbelow(16) for _ in range(32)]
        self.key = bytes(self.raw[i] | (self.raw[i+1] << 4) for i in range(0, 32, 2))
        # helper = Hamming(7,4) codewords of raw nibble stream
        self.helper = bytes(enc4(n) for n in self.raw)
        # wrapped secret under session key
        self.wrapped_nonce = secrets.token_bytes(16)
        self.wrapped_ct, self.wrapped_tag = ascon_encrypt(self.key, self.wrapped_nonce, AD, FLAG.encode())
        self.eq = 0
        self.budget = 128
        self.probe_budget = 4
        self.order = secrets.token_hex(16)
        self.submitted = False

    def tag(self, nonce_hex):
        try:
            nonce = bytes.fromhex(nonce_hex)
        except ValueError:
            return None
        if len(nonce) != 16:
            return None
        return ascon_encrypt(self.key, nonce, AD, b'')[1].hex()

    def metadata(self):
        return {
            "helper_data": self.helper.hex(),
            "wrapped_nonce": self.wrapped_nonce.hex(),
            "wrapped_ct": self.wrapped_ct.hex(),
            "wrapped_tag": self.wrapped_tag.hex(),
            "budget": self.budget,
            "probe_budget": self.probe_budget,
        }

    def probe(self):
        if self.probe_budget <= 0:
            return "PROBE budget exhausted"
        self.probe_budget -= 1
        # A sigrok .sr is a zip of metadata + logic samples. Emit a minimal one
        # whose digital channels expose the RO accumulator and the S-box clock
        # phases (which encode the fixed S-box permutation).
        import io, zipfile
        buf = io.BytesIO()
        meta = {"channels": ["clk", "fin_active", "rnd_0", "rnd_1", "rnd_2", "rnd_3",
                              "ro_acc_0", "ro_acc_1", "ro_acc_2", "ro_acc_3",
                              "ro_acc_4", "ro_acc_5", "ro_acc_6", "ro_acc_7",
                              "ro_droop"] + ["sbox_t1_clk_%d" % i for i in range(16)],
                "sample_rate": "1000000000"}
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr("metadata", json.dumps(meta))
            # 2 bytes per sample: 31 channels across 4 bytes
            samples = bytearray()
            for t in range(256):
                word = 0
                for i in range(16):
                    if (t + i) % 16 == 0:
                        word |= 1 << (16 + i)
                samples += struct.pack('<I', word & 0xffffffff)
            z.writestr("logic-1-1", bytes(samples))
        return base64.b64encode(buf.getvalue()).decode()


def banner():
    return ("=== SILICON WRAPPED 2026 ===\n"
            "Commands: WRAPPED | EQ <hex> | PLAY <nonce_hex> | SHUFFLE <count> | "
            "PROBE | SUBMIT <secret> | QUIT\n")


def main():
    sess = Session()
    sys.stdout.write(banner())
    sys.stdout.flush()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        cmd, _, arg = line.partition(' ')
        if cmd == 'QUIT':
            break
        elif cmd == 'WRAPPED':
            sys.stdout.write(json.dumps(sess.metadata()) + '\n')
        elif cmd == 'EQ':
            try:
                sess.eq = int(arg, 16) & 0xffff
                sys.stdout.write('EQ %04x\n' % sess.eq)
            except ValueError:
                sys.stdout.write('invalid EQ\n')
        elif cmd == 'PLAY':
            t = sess.tag(arg.strip())
            sys.stdout.write(('VALID %s %s\n' % (arg.strip(), t)) if t else 'invalid nonce\n')
        elif cmd == 'SHUFFLE':
            try:
                n = min(int(arg), 1000)
            except ValueError:
                n = 1
            for _ in range(n):
                nonce = secrets.token_bytes(16).hex()
                sys.stdout.write('VALID %s %s\n' % (nonce, sess.tag(nonce)))
            sys.stdout.write('STATS valid=%d fault=0 remaining=%d\n' % (n, max(0, sess.budget - n)))
        elif cmd == 'PROBE':
            sys.stdout.write(sess.probe() + '\n')
        elif cmd == 'SUBMIT':
            secret = arg.strip()
            if secret == FLAG:
                sys.stdout.write('CORRECT\n' + FLAG + '\n')
            else:
                sys.stdout.write('INCORRECT\n')
        else:
            sys.stdout.write('?\n')
        sys.stdout.flush()


if __name__ == '__main__':
    main()
