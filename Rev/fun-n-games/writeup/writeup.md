# Writeup — fun-n-games (Rev, 338 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Rev / fun-n-games — 338 pts, 288 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The stripped binary contains a second ELF and several game stages.

## Solution

The outer tracer handles `brk` messages from an embedded stage ELF. Its reachable Mastermind code is `5245`; `3204` and the nearby fake flag belong to a fallback path. After the code, three domino rounds lead into 18 stage-VM moves and nine scoring claims. The stage finalizer derives a ChaCha20 stream with HKDF and checks the first eight bytes of the output hash.

The static reproducer below extracts the stage in memory, models every tracer reply and VM move, then derives the same 50-byte output. The resulting hash prefix matched the stage's embedded check, and the platform accepted the flag.

**Process**

1. Extract the nested stage ELF and verify its digest against the outer file. The visible `3204` Mastermind code and nearby flag-shaped string lie on an untraced fallback path.
2. Model the outer tracer's responses to the stage. The reachable Mastermind code is `5245`. Continue through the three domino rounds, then reproduce the stage VM's 18 accepted moves and nine scoring claims.
3. Apply the stage finalizer's HKDF-derived ChaCha20 stream to the completed VM state. The 50-byte result has SHA-256 prefix `0e2209cebc11b857`, matching the embedded check. The platform accepted its flag.

Extracts constants from the AArch64 binary and solves its staged checks offline.

```python
#!/usr/bin/env python3
"""fun-n-games (backdoor26, rev) -- deterministic offline reproducer (fable second opinion).

Static only: parses bytes out of the supplied AArch64 ELF(s); nothing from the challenge is
executed, no network, single thread, runs in well under a second.

    python3 -I fable_solve.py files/challenge [stage.elf] [--disasm]

* outer ELF  : files/challenge (sha256 5c1a96e2...e0b0)
* stage ELF  : optional.  If omitted it is decrypted in memory from the outer ELF
               (HKDF-SHA256 + AES-256-CBC, needs the `cryptography` package).  Either way its
               SHA-256 must equal the digest the outer ELF embeds at 0x694090.

Model (addresses are virtual addresses in the respective ELF):
  outer 0x402950  ptrace tracer: handles `brk` requests {magic "6202PART", op, byte, arg32, reply32}
        op1 Mastermind, op2 deal (case 2), op3 commit, op4 play(0x1c)/claim(0x1d), op5 finalize (case 5)
  stage 0x403d40  per-move routine: decrypts a 74-byte bytecode program (opcode permutation keyed by the
        Mastermind code), runs it on VM 0x4059b0, commits to the tracer and ratchets keys
  stage 0x405ea0  finalizer: HKDF + ChaCha20 keystream XOR 50 bytes @0x698318, accepted iff
        SHA256(out)[:8] == 8 bytes @0x698310
"""
import hashlib
import hmac
import struct
import sys
from pathlib import Path

OUTER_LO, OUTER_FILESZ = 0x400000, 0x761674     # first PT_LOAD of the outer ELF (offset 0)
STAGE_LO, STAGE_FILESZ = 0x400000, 0x38133c     # first PT_LOAD of the stage ELF (offset 0)


def H(key, data):
    return hmac.new(bytes(key), bytes(data), hashlib.sha256).digest()


def hkdf(salt, ikm, info, length):
    prk = H(salt, ikm)
    okm, t, i = b'', b'', 1
    while len(okm) < length:
        t = H(prk, t + info + bytes([i]))
        okm += t
        i += 1
    return okm[:length]


def _rotl(v, n):
    return ((v << n) & 0xffffffff) | (v >> (32 - n))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_keystream(key, counter, nonce12, n):
    """OpenSSL EVP 'ChaCha20' keystream; its 16-byte IV is LE32(counter) || nonce12."""
    out = b''
    const = struct.unpack('<4I', b'expand 32-byte k')
    k = struct.unpack('<8I', key)
    nn = struct.unpack('<3I', nonce12)
    ctr = counter
    while len(out) < n:
        st = list(const) + list(k) + [ctr & 0xffffffff] + list(nn)
        w = st[:]
        for _ in range(10):
            _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13); _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
            _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12); _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
        out += struct.pack('<16I', *[(w[i] + st[i]) & 0xffffffff for i in range(16)])
        ctr += 1
    return out[:n]


class Img:
    def __init__(self, blob, lo, filesz):
        self.b, self.lo, self.hi = blob, lo, lo + filesz

    def at(self, va, n):
        assert self.lo <= va and va + n <= self.hi, hex(va)
        return self.b[va - self.lo: va - self.lo + n]


def derive_stage(outer):
    """outer main 0x4016c0: key = HKDF(ikm @0x693fa0, info 'a\\0'), AES-256-CBC, IV @0x693f90."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = hkdf(bytes(32), outer.at(0x693fa0, 32), b'a\x00', 32)
    dec = Cipher(algorithms.AES(key), modes.CBC(outer.at(0x693f90, 16))).decryptor()
    plain = dec.update(outer.at(0x6940c0, 0x3e4a90)) + dec.finalize()
    un = padding.PKCS7(128).unpadder()
    return un.update(plain) + un.finalize()


# ------------------------------------------------------------------ outer tracer (0x402950)
class Tracer:
    """State block S is the 0x138-byte heap object created by op 1 on an exact guess.
    key=S[0:0x20]  seeds=S[0x20:0x80]  guess=S[0x80:0x84]  table ends=S[0x84:0x86]  hand=S[0x86:0x92]
    A (in hand, 7x7)=S[0x92:0xc3]  B (used, 7x7)=S[0xc3:0xf4]  sum=u16 S[0xf4]  Hc=S[0xf6:0x116]
    st116/st117=S[0x116],S[0x117]  score=u16 S[0x118]  f11a=S[0x11a]  nclaim=S[0x11c]  nplayed=S[0x120]
    rnd=S[0x124]  mv=S[0x128]  opc=u16 S[0x12c]  phase=S[0x130]  f134,f135  err=S[0x136]"""

    def __init__(self, outer):
        self.K0 = outer.at(0x693fc0, 32)
        self.seeds = [outer.at(0x694018 + 32 * i, 32) for i in range(3)]
        self.secret = bytes(a ^ b for a, b in zip(outer.at(0x694010, 4), H(self.K0, bytes([7, 0]))[:4]))
        self.init16 = outer.at(0x694080, 16)
        self.S = None
        self.attempts = 0

    def guess(self, g4):                                   # op 1 (0x402dc0 / 0x40321c)
        g = bytes(x % 7 for x in g4)
        if self.S is not None:
            self.S['err'] = 1
            return None
        if self.attempts > 9:
            return None
        self.attempts += 1
        exact, ca, cb = 0, [0] * 7, [0] * 7
        for i in range(4):
            if g[i] == self.secret[i]:
                exact += 1
            else:
                ca[g[i] % 7] += 1
                cb[self.secret[i] % 7] += 1
        partial = sum(min(x, y) for x, y in zip(ca, cb))
        if exact == 4:
            i0, i1, i2, i3 = struct.unpack('<4I', self.init16)
            self.S = dict(key=self.K0, guess=g, hand=[], A=set(), B=set(), sum=0,
                          Hc=H(self.K0, bytes([3, 0]) + g), st116=0xff, st117=0xff, score=0, f11a=0,
                          nclaim=i0, nplayed=i1, rnd=i2, mv=i3, opc=0, phase=1, f134=0, f135=0, err=0)
        return exact, partial

    @staticmethod
    def deal(seed, guess4, rnd):                           # 0x4037f0
        stream = b''.join(H(seed, bytes([0x50, 0]) + bytes(guess4) + bytes([rnd & 0xff]) + struct.pack('<I', c))
                          for c in range(2))
        tiles = [(a, b) for a in range(7) for b in range(a, 7)]
        for n in range(1, 28):                             # Fisher-Yates, i = 27..1
            i = 28 - n
            j = stream[n - 1] % (i + 1)
            tiles[i], tiles[j] = tiles[j], tiles[i]
        t0 = tiles[0]
        if stream[27] & 1:
            t0 = (t0[1], t0[0])
        return t0, tiles[1:7]

    def op_deal(self):                                     # op 2 = "case 2" (0x403020)
        S = self.S
        S['opc'] = (S['opc'] + 1) & 0xffff
        old = S['rnd']
        new = old + 1
        S['rnd'] = new
        if new > 3:
            S['err'] = 1
            use = 1
        else:
            if not (S['phase'] == 1 and S['mv'] == old * 6 + 1):
                S['err'] = 1
            use = 1 if old > 2 else new
        t0, hand = self.deal(self.seeds[use - 1], S['guess'], new)
        S['hand'] = hand
        S['A'] = set((min(a, b), max(a, b)) for a, b in hand)
        S['B'] = {(min(t0), max(t0))}
        S['sum'] = t0[0] + t0[1]
        return S['Hc'][:16], t0[0], t0[1]                  # reply[0:16], reply[16], reply[17]

    def op_play(self, x1, x2):                             # op 4, selector 0x1c (0x4034c0)
        S = self.S
        S['opc'] = (S['opc'] + 1) & 0xffff
        if S['err'] or S['f134'] or S['rnd'] == 0 or S['phase'] != 1:
            S['err'] = 1
            return 3
        a, b = min(x1, 0xff), min(x2, 0xff)
        S['f134'] = 1
        if a > 6 or b > 6:
            S['st116'] = 3
            return 3
        t = (min(a, b), max(a, b))
        if t in S['B']:
            S['st116'] = 2
            return 2
        if t not in S['A']:
            S['st116'] = 3
            return 3
        S['B'].add(t)
        S['sum'] = (S['sum'] + a + b) & 0xffff
        S['st116'] = 0
        S['nplayed'] += 1
        return 0

    def op_claim(self, x1):                                # op 4, selector 0x1d (0x403ef0)
        S = self.S
        S['opc'] = (S['opc'] + 1) & 0xffff
        v = min(x1, 0xff)
        if S['err'] or S['f135'] or S['st116'] != 0:
            S['err'] = 1
            return struct.unpack('<H', H(S['key'], bytes([8, 0]) + S['Hc'] + bytes([v]))[:2])[0]
        sm = S['sum']
        S['st117'] = v
        S['f135'] = 1
        if sm % 5 == 0 and sm > 4 and x1 == sm // 5:
            S['score'] = (S['score'] + sm // 5) & 0xffff
            S['f11a'] = 1
            S['nclaim'] += 1
        else:
            S['f11a'] = 0
        return struct.unpack('<H', H(S['key'], bytes([9, 0]) + S['Hc'] + bytes([S['mv'] & 0xff, v]))[:2])[0]

    def op_commit(self, idx, arg32):                       # op 3 (0x403ac0)
        S = self.S
        S['opc'] = (S['opc'] + 1) & 0xffff
        idx &= 0xff
        good = (idx == S['mv'] and S['rnd'] != 0 and S['phase'] == 1)
        if not good:
            S['err'] = 1
        if good and not S['err']:
            data = (bytes([4, 0]) + S['Hc'] + bytes([idx]) + bytes(arg32) + bytes([S['st116']]) +
                    struct.pack('<H', S['sum']) + bytes([S['st117'], S['f11a']]) +
                    struct.pack('<H', S['score']) + struct.pack('<H', S['opc']))
        else:
            data = bytes([8, 0]) + S['Hc'] + bytes([idx]) + bytes(arg32)
        S['Hc'] = H(S['key'], data)
        S['mv'] += 1
        if S['mv'] > 0x12:
            S['phase'] = 2
        S['st116'] = S['st117'] = 0xff
        S['f11a'] = S['f134'] = S['f135'] = 0
        return S['Hc']

    def op_final(self):                                    # op 5 = "case 5" (0x402e60)
        S = self.S
        S['opc'] = (S['opc'] + 1) & 0xffff
        if S['phase'] != 2:
            S['err'] = 1
        S['phase'] = 3
        tag = 8
        if not S['err'] and S['nplayed'] == 0x12:
            tag = 10 if S['nclaim'] == 9 else 8
        data = (bytes([tag, 0]) + S['Hc'] + struct.pack('<H', S['score']) +
                bytes([S['nclaim'] & 0xff]) + struct.pack('<H', S['opc']))
        return H(S['key'], data), tag


# ------------------------------------------------------------------ stage
OPN = {0: 'HALT', 1: 'PUSH', 2: 'LOAD', 3: 'STORE', 4: 'LOADI', 5: 'STOREI', 6: 'ADD', 7: 'SUB', 8: 'MUL', 9: 'MOD',
       0xa: 'MIN', 0xb: 'MAX', 0xc: 'EQ', 0xd: 'NE', 0xe: 'LT', 0xf: 'LAND', 0x10: 'LOR', 0x11: 'NOT', 0x12: 'DUP',
       0x13: 'DROP', 0x14: 'SWAP', 0x15: 'OVER', 0x16: 'JMP', 0x17: 'JZ', 0x18: 'JNZ', 0x19: 'XOR', 0x1a: 'SHL',
       0x1b: 'SAR', 0x1c: 'SYS_PLAY', 0x1d: 'SYS_CLAIM', 0x1e: 'GT', 0x1f: 'NOP'}
M64 = (1 << 64) - 1


def s64(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


class Stage:
    """obj = stage state object (stack of main 0x4016c0).  k1..k4 = obj[4:0x84], h88 = obj[0x88:0xa8],
    x1ba/x1da/x1fa/x2ca = the 32-byte fields at those offsets, mem = u16[10] at obj+0x24a
    (0 left end, 1 right end, 2 running total, 3/4 tile a/b, 5 status, 6 claim receipt, 7 claim, 8 side)."""

    def __init__(self, st, tracer, guess4):
        self.st, self.tr, self.guess = st, tracer, bytes(guess4)
        self.k1 = H(st.at(0x697a48, 32), bytes([0x10, 0]))                      # wrapper 0x402a94
        self.h88 = H(st.at(0x697b88, 32), bytes([0x11, 0]) + self.guess)        # 0x403834
        self.code = [st.at(0x697c88 + 0x4a * i, 0x4a) for i in range(18)]
        self.mem = [0] * 10
        self.nok = 0
        self.vmfail = 0

    def start(self):
        st = self.st
        h16, b0, b1 = self.tr.op_deal()                                         # 0x403834 -> op 2
        self.b = [b0 % 7, b1 % 7]
        self.k2 = H(self.k1, bytes([0x12, 0]) + st.at(0x697ae8, 32) + h16[:8] + self.h88)   # 0x402b90
        self.k3 = H(self.k2, bytes([0x13, 0]) + st.at(0x697ac8, 32) + h16[8:16])            # 0x402d10
        self.k4 = H(self.k3, bytes([0x14, 0]) + st.at(0x697aa8, 32) + bytes(self.b))        # 0x402ea0
        self.x1ba = H(self.k4, bytes([0x15, 0]))
        self.x1da = bytes(32)
        self.x1fa = self.k4
        self.x2ca = H(self.k4, bytes([0x30, 0]) + self.h88)

    def perm(self, idx):                                                        # 0x405840
        h3 = H(H(self.h88, bytes([0x16, 0])), bytes([0x17, 0, idx & 0xff]))
        p = list(range(256))
        ctr, buf, w3 = 0, b'', 0
        for i in range(255, 0, -1):
            if w3 == 0:
                buf = hashlib.sha256(h3 + struct.pack('<I', ctr)).digest()
                ctr += 1
                w3 = 0x1f
            else:
                w3 -= 1
            j = buf[w3] % (i + 1)
            p[i], p[j] = p[j], p[i]
        T = [0] * 256
        for i in range(256):
            T[p[i]] = i
        return T

    def disasm(self, idx):
        T, code, pc, out = self.perm(idx), self.code[idx - 1], 0, []
        while pc < len(code):
            op = T[code[pc]]
            nm = OPN.get(op, 'BAD%02x' % op)
            if op in (1, 0x16, 0x17, 0x18):
                out.append('%02x: %s 0x%04x' % (pc, nm, struct.unpack('<H', code[pc + 1:pc + 3])[0])); pc += 3
            elif op in (2, 3):
                out.append('%02x: %s %d' % (pc, nm, code[pc + 1])); pc += 2
            else:
                out.append('%02x: %s' % (pc, nm)); pc += 1
        return out

    def vm(self, idx, side, a, b, claim):                                       # 0x4059b0
        T, code = self.perm(idx), self.code[idx - 1]
        n, mem = len(code), self.mem
        mem[3], mem[4], mem[7], mem[8] = a, b, claim, side
        stk, pc, steps = [], 0, 0
        imm16 = lambda: struct.unpack('<H', code[pc + 1:pc + 3])[0]
        while True:
            op = T[code[pc]]
            if op in (1, 0x16, 0x17, 0x18) and pc + 3 > n: return None
            if op in (2, 3) and pc + 2 > n: return None
            if op > 0x1f: return None
            nxt = pc + 1
            if op == 0:
                return [mem[5], mem[0], mem[1], mem[2], mem[6]]
            elif op == 1:
                if len(stk) > 0x1f: return None
                stk.append(imm16()); nxt = pc + 3
            elif op == 2:
                if len(stk) > 0x1f or code[pc + 1] > 9: return None
                stk.append(mem[code[pc + 1]]); nxt = pc + 2
            elif op == 3:
                if not stk or code[pc + 1] > 9: return None
                mem[code[pc + 1]] = stk.pop() & 0xffff; nxt = pc + 2
            elif op == 4:
                if not stk or stk[-1] > 9: return None
                stk[-1] = mem[stk[-1]]
            elif op == 5:
                if len(stk) < 2 or stk[-1] > 9: return None
                k = stk.pop(); mem[k] = stk.pop() & 0xffff
            elif op in (6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10, 0x19, 0x1a, 0x1b, 0x1e):
                if len(stk) < 2: return None
                y = s64(stk.pop()); x = s64(stk.pop())
                if op == 6: r = x + y
                elif op == 7: r = x - y
                elif op == 8: r = x * y
                elif op == 9:
                    if y == 0: r = 0
                    else:
                        q = abs(x) // abs(y)
                        r = x - (-q if (x < 0) != (y < 0) else q) * y
                elif op == 0xa: r = min(x, y)
                elif op == 0xb: r = max(x, y)
                elif op == 0xc: r = int(x == y)
                elif op == 0xd: r = int(x != y)
                elif op == 0xe: r = int(y > x)
                elif op == 0xf: r = int(x != 0 and y != 0)
                elif op == 0x10: r = int((x | y) != 0)
                elif op == 0x19: r = x ^ y
                elif op == 0x1a: r = x << (y & 0x3f)
                elif op == 0x1b: r = x >> (y & 0x3f)
                else: r = int(y < x)
                stk.append(r & M64)
            elif op == 0x11:
                if not stk: return None
                stk[-1] = int(stk[-1] == 0)
            elif op == 0x12:
                if not stk or len(stk) > 0x1f: return None
                stk.append(stk[-1])
            elif op == 0x13:
                if not stk: return None
                stk.pop()
            elif op == 0x14:
                if len(stk) < 2: return None
                stk[-1], stk[-2] = stk[-2], stk[-1]
            elif op == 0x15:
                if len(stk) < 2 or len(stk) > 0x1f: return None
                stk.append(stk[-2])
            elif op == 0x16:
                nxt = imm16()
            elif op == 0x17:
                if not stk: return None
                nxt = imm16() if stk.pop() == 0 else pc + 3
            elif op == 0x18:
                if not stk: return None
                nxt = imm16() if stk.pop() != 0 else pc + 3
            elif op == 0x1c:                                # callback 0x405e40 -> tracer op 4/0x1c
                if len(stk) < 2: return None
                x2 = stk.pop(); x1 = stk.pop()
                stk.append(self.tr.op_play(x1, x2))
            elif op == 0x1d:                                # callback 0x405e40 -> tracer op 4/0x1d
                if not stk: return None
                stk[-1] = self.tr.op_claim(stk[-1])
            pc = nxt
            steps += 1
            if steps > 0xfff or pc >= n:
                return None

    def move(self, idx, side, a, b, claim):                                     # 0x403d40
        if (idx - 1) % 6 == 0:                                                  # round start (0x404360)
            self.mem[0], self.mem[1], self.mem[2] = self.b[0], self.b[1], self.b[0] + self.b[1]
            self.x2ca = H(self.x2ca, bytes([0x35, 0, ((idx - 1) // 6 + 1) & 0xff]) + bytes(self.b))
        i8 = idx & 0xff
        h1 = H(self.k4, bytes([0x20, 0]) + self.x1ba + self.x1da + bytes([i8, side, a, b, claim]))
        self.x1ba = h1
        out = self.vm(idx, side, a, b, claim)
        if out is None:
            self.vmfail = 1
            out = [1, 0, 0, 0, 0]
        Hn = self.tr.op_commit(i8, h1)                                          # op 3, arg32 = h1
        self.x1da = Hn
        okm = hkdf(h1, self.x1fa, bytes([0x21, 0, i8]) + Hn, 44)
        self.x1fa = okm[:32]
        ks = chacha20_keystream(okm[:32], i8, okm[32:44], 48)                   # obj[0x21a:0x24a]
        self.x2ca = H(self.x2ca, bytes([0x31, 0, i8, side, out[0] & 0xff, out[1] & 0xff, out[2] & 0xff]) +
                      struct.pack('<H', out[3]) + bytes([claim]) + struct.pack('<H', out[4]))
        if out[0] == 0:
            self.nok += 1                                                       # obj[0x2ec]
        rc = hkdf(h1, self.k4, bytes([0x22, 0]), 32)                            # 0x406900(obj, 1) print-only
        self.receipt = bytes(x ^ y for x, y in zip(rc, ks[16:48]))
        return out

    def next_round(self):                                                       # 0x40553c -> op 2
        _, b0, b1 = self.tr.op_deal()
        self.b = [b0 % 7, b1 % 7]

    def final(self):                                                            # 0x405ea0 / 0x4066f0
        F, tag = self.tr.op_final()                                             # op 5
        okm = hkdf(self.x2ca, self.x1fa, bytes([0x34, 0]) + F, 44)
        ks = chacha20_keystream(okm[:32], 0, okm[32:44], 50)
        out = bytes(x ^ y for x, y in zip(ks, self.st.at(0x698318, 50)))
        ok = (self.nok == 18 and not self.vmfail and
              hashlib.sha256(out).digest()[:8] == self.st.at(0x698310, 8))
        return out, ok, tag


def lines(start, hand):
    """Every legal full play-out of one round: [(side, a, b, running_total)] (a must equal that end)."""
    res = []

    def rec(left, right, remaining, total, seq):
        if not remaining:
            res.append(list(seq))
            return
        for i, (x, y) in enumerate(remaining):
            rest = remaining[:i] + remaining[i + 1:]
            for (a, b) in sorted({(x, y), (y, x)}):
                if a == left:
                    seq.append((0, a, b, total + a + b)); rec(b, right, rest, total + a + b, seq); seq.pop()
                if a == right:
                    seq.append((1, a, b, total + a + b)); rec(left, b, rest, total + a + b, seq); seq.pop()

    rec(start[0], start[1], list(hand), start[0] + start[1], [])
    return res


def scoring(seq):
    return sum(1 for (_, _, _, s) in seq if s % 5 == 0 and s > 4)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    outer_blob = Path(args[0]).read_bytes()
    outer = Img(outer_blob, OUTER_LO, OUTER_FILESZ)
    stage_blob = Path(args[1]).read_bytes() if len(args) > 1 else derive_stage(outer)
    assert hashlib.sha256(stage_blob).digest() == outer.at(0x694090, 32), 'stage != digest embedded in outer'
    st = Img(stage_blob, STAGE_LO, STAGE_FILESZ)
    print('outer sha256', hashlib.sha256(outer_blob).hexdigest())
    print('stage sha256', hashlib.sha256(stage_blob).hexdigest(), '(matches outer @0x694090)')

    tr = Tracer(outer)
    g = tr.secret
    code = ''.join(str(x) for x in g)
    print('tracer Mastermind code:', code, '| stage untraced fallback code:',
          ''.join(str(x) for x in st.at(0x697b80, 4)))
    assert all(x <= 6 for x in g) and tr.guess(g) == (4, 0)
    sg = Stage(st, tr, g)
    sg.start()
    if '--disasm' in sys.argv:
        for i in range(1, 19):
            print('--- program for move', i)
            print('\n'.join(sg.disasm(i)))
    transcript, idx = [code], 0
    for rnd in (1, 2, 3):
        if rnd > 1:
            sg.next_round()
        start, hand = tuple(sg.b), tr.S['hand']
        ls = lines(start, hand)
        top = max(scoring(x) for x in ls)
        best = [x for x in ls if scoring(x) == top]
        assert top == 3 and len(best) == 1, (rnd, top, len(best))
        print('round %d: table %d|%d hand %s -> %d legal lines, exactly one with 3 scoring plays' %
              (rnd, start[0], start[1], ' '.join('%d%d' % t for t in hand), len(ls)))
        for (side, a, b, s) in best[0]:
            idx += 1
            claim = s // 5 if (s % 5 == 0 and s > 4) else 0
            out = sg.move(idx, side, a, b, claim)
            assert out[0] == 0, (idx, out)
            transcript += ['LR'[side], '%d%d' % (a, b), str(claim)]
            print('  move %2d: %s %d%d claim %d | ends %d|%d total %2d score %2d | H=%s receipt=%s' %
                  (idx, 'LR'[side], a, b, claim, out[1], out[2], out[3], tr.S['score'],
                   sg.x1da.hex(), sg.receipt.hex()))
    assert tr.S['nplayed'] == 18 and tr.S['nclaim'] == 9 and tr.S['err'] == 0
    out, ok, tag = sg.final()
    print('tracer final tag', tag, '| claims', tr.S['nclaim'], '| score', tr.S['score'], '| opcount', tr.S['opc'])
    print('sha256(output)[:8] =', hashlib.sha256(out).digest()[:8].hex(), '| embedded @0x698310 =',
          st.at(0x698310, 8).hex())
    print('stdin transcript:', ' '.join(transcript))
    print('verified:', ok)
    print('output (%d bytes): %s' % (len(out), out.decode('latin-1')))
    assert ok and tag == 10


if __name__ == '__main__':
    main()
```

**Flag:** `flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}`
