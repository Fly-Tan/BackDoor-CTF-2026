# Writeup — Dead Ringer 1 (Forensics, 492 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Forensics / Dead Ringer 1 — 492 pts, 68 solves · [`../description.md`](../description.md)
- **Handout:** none shipped with the challenge (see `../description.md` for any external links)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The desk phone's NAND dump contains captures, recordings, package records and decoy paperwork. The prompt asks which Orrery transfer arrived.

## Solution

Correcting BCH errors, retaining older block generations and rebuilding the flash volume recovered five deleted Wi-Fi captures with matching ultrasonic recordings. Beacon timing carries the radio data. The acoustic bursts give twelve six-character labels per radio. Concatenating those labels in first-occurrence order, applying the current package order and appending the suffix from the last fully acknowledged package opens the 96-byte OpenSSL AES-256-CBC radio messages. An incomplete package does not advance the suffix.

The package register names `VX-0436` as Orrery. Its first attempt did not get both acknowledgments. The late retry did: part 1 ACK `be7ae8e3` and part 2 ACK `19ef4eb0`. The decrypted message fragments join into the accepted flag. A 47-hour, 36-minute, 12-second phone-clock correction puts that successful transfer on March 14 while node7 was badged inside. The archive's receipt-looking flags were convincing but belonged to other transfer claims.

The flash scripts below correct and rebuild the NAND filesystem. The next block recovers the beacon and relay framing, and the last replays the stateful message passwords. The same decoder is used for Part 2.

**Process**

1. Check the image geometry before carving. After the 0x407-byte reader header, 758 erase blocks contain 128 pages each. Each 4,320-byte page has eight 512-byte data sectors with 16-byte spare areas, plus 96 bytes of page metadata.
2. Recover the six-error BCH code from the vendor calibration sectors: 4,096 data bits, 84 parity bits, generator `0x1274d57b05844cb97c47cd` over field polynomial `0x60d5`. Correct sectors before interpreting files; retain uncorrectable locations and older copies rather than filling damaged bytes with guesses.
3. Reverse the handset's sector scrambler using the known zero and erased padding in block headers. Its location state depends on physical block, page, sector and erase count. Validate the rule against header constants and padding observations, then strip spare bytes to obtain 4,096-byte logical pages.
4. Rebuild NXFS from `NXEC` and `NXVD` headers, keeping every physical generation of each of the 508 logical blocks. The current directory alone loses deleted entries because slots were reused and their first-page pointers cleared. Older directory copies identify the capture and recording starts.
5. Reconstruct five deleted gzip/PCAP and WAV pairs. Join older allocation-table chains with committed journal page runs at their longest exact overlap. At page forks, keep gzip branches whose decompressed PCAP records have valid lengths and continuous timestamps; check each completed compressed file against its recorded CRC32. Select historical PCM pages where later recordings overwrote earlier audio.
6. The apparent March 10 export archives open with ultrasonic room-display codes, but their flag-shaped receipt names J. Marlow. For the delivery question, examine the recovered Wi-Fi captures instead. Strip radiotap headers, group 802.11 beacons by short-lived BSSID and link successive BSSIDs into four radio streams.
7. The beacon interval is 102,400 microseconds. Subtract the nearest whole number of intervals from each timestamp gap; residuals near +1,400 and -1,400 microseconds encode bits. Scan bit offsets for preamble `b585`, then parse the length and payload. `Salted__` marks 96-byte encrypted records; ACK records identify message IDs using the first four bytes after that marker.
8. Detect the rising ultrasonic chirps in each matching WAV. Each burst has 16 tone-pair symbols: four synchronization symbols followed by twelve Base64 symbols. The latter decode to a six-character fragment with length and zero-byte checks. Match each burst to a radio by its timing against BSSID changes, yielding twelve fragments per encrypted record.
9. Use the handset's recorded OpenSSL AES-256-CBC/PBKDF2 settings. Join a radio's fragments in its current order, append the suffix from the last fully acknowledged package and decrypt. The first `VX-0436` attempt has no complete ACK and must not update that state. Its retry has both ACKs, `be7ae8e3` and `19ef4eb0`, and its part 1/2 and 2/2 plaintexts form the flag.
10. Derive clock drift from `SYNC` uptime counters on all four radios. Add 171,372 seconds to the later phone timestamps. The successful retry then falls on March 14 during node7's badge window. The package register names `VX-0436` as Orrery; both parts have later ACKs. Those independent records select the accepted transfer over the plausible archive receipts.

| Capture | Package                 | Receipt state               | Effect on later password                              |
| ------- | ----------------------- | --------------------------- | ----------------------------------------------------- |
| A       | `VX-0397`               | ACK `6513cb8b`              | Set suffix `Akxd5i`                                   |
| B       | `VX-0419`               | ACK `b4bce404`              | Set suffix `SknYHa`                                   |
| C       | `VX-0436` first attempt | Neither part ACKed          | Keep B's state                                        |
| D       | `VX-0436` retry         | ACKs `be7ae8e3`, `19ef4eb0` | Decrypt both flag fragments; then set suffix `g7M6gs` |
| E       | `VX-0442`               | No ACK                      | No completed delivery                                 |

A missing beacon must retain its time slot; otherwise later frame bits shift. This helper returns one bit per inferred slot and marks uncertain gaps for rejection during frame validation.

```python
def gap_bits(previous_us, next_us):
    gap = next_us - previous_us
    slots = round(gap / 102400)
    residual = gap - slots * 102400
    bit = "1" if residual > 0 else "0"
    if slots == 1:
        return bit
    if slots == 2 and abs(residual) > 1400:
        return bit * 2
    return "?" * max(slots, 0)
```

Corrects NAND page errors with the recovered BCH code.

```python
"""BCH(GF(2^14), t=6) decoder for the VS-N7R2 spare-area ECC (recovered from vendor calibration pages).
Codeword = 4096 data bits (MSB-first per byte) followed by 84 parity bits
(spare bytes 0..9 and high nibble of byte 10, MSB-first), parity XOR MASK.
"""
PRIM = 0x60d5
G = 0x1274d57b05844cb97c47cd
MASK = 0x875ecf6d7b2f0f16c9f96
N = 16383
T = 6
NBITS = 4096 + 84

EXP = [0] * (2 * N); LOG = [0] * (N + 1)
_x = 1
for _i in range(N):
    EXP[_i] = _x; LOG[_x] = _i
    _x <<= 1
    if _x & 0x4000: _x ^= PRIM
for _i in range(N, 2 * N): EXP[_i] = EXP[_i - N]

def gmul(a, b):
    if a == 0 or b == 0: return 0
    return EXP[LOG[a] + LOG[b]]

def ginv(a):
    return EXP[N - LOG[a]]

# byte-wise remainder table: T8[b] = (b(x) * x^84) mod G  for 8-bit b
def _pmod(a):
    while a.bit_length() > 84:
        a ^= G << (a.bit_length() - 85)
    return a
T8 = [_pmod(b << 84) for b in range(256)]
M84 = (1 << 84) - 1

def remainder(data):
    r = 0
    for byte in data:
        top = (r >> 76) ^ byte
        r = ((r << 8) & M84) ^ T8[top]
    return r

def parity_of(data):
    return remainder(data) ^ MASK

def spare_parity(spare):
    return int.from_bytes(spare[:11], 'big') >> 4

def syndrome_rem(data, spare):
    """84-bit remainder of received word; 0 means consistent."""
    return remainder(data) ^ spare_parity(spare) ^ MASK

def decode(data, spare):
    """Return (status, corrected_data, corrected_spare, positions).
    status: 0 clean, k>0 corrected k bits, -1 uncorrectable."""
    rem = syndrome_rem(data, spare)
    if rem == 0:
        return 0, data, spare, []
    # syndromes S_1..S_12 from remainder polynomial
    bits = [j for j in range(84) if rem >> j & 1]
    S = [0] * (2 * T + 1)
    for i in range(1, 2 * T + 1):
        s = 0
        for j in bits: s ^= EXP[(i * j) % N]
        S[i] = s
    # Berlekamp-Massey
    C = [1] + [0] * (2 * T + 1); B = [1] + [0] * (2 * T + 1); L = 0; m = 1; b = 1
    for n in range(2 * T):
        d = S[n + 1]
        for i in range(1, L + 1):
            d ^= gmul(C[i], S[n + 1 - i])
        if d == 0:
            m += 1
        else:
            coef = gmul(d, ginv(b))
            Tm = C[:]
            for i in range(0, 2 * T + 1 - m):
                if B[i]: C[i + m] ^= gmul(coef, B[i])
            if 2 * L <= n:
                L = n + 1 - L; B = Tm; b = d; m = 1
            else:
                m += 1
    if L > T: return -1, data, spare, []
    # Chien search over shortened positions
    pos = []
    for j in range(NBITS):
        # root X^-1 = alpha^-j
        v = 0
        for i in range(L + 1):
            if C[i]: v ^= EXP[(LOG[C[i]] + (N - j) * i) % N]
        if v == 0: pos.append(j)
    if len(pos) != L: return -1, data, spare, []
    d = bytearray(data); s = bytearray(spare)
    for j in pos:
        if j >= 84:
            idx = 4095 - (j - 84); d[idx // 8] ^= 0x80 >> (idx % 8)
        else:
            idx = 83 - j; s[idx // 8] ^= 0x80 >> (idx % 8)
    if syndrome_rem(bytes(d), bytes(s)) != 0: return -1, data, spare, []
    return L, bytes(d), bytes(s), pos

def describe(pos):
    out = []
    for j in pos:
        if j >= 84:
            idx = 4095 - (j - 84); out.append(('data', idx // 8, 7 - idx % 8))
        else:
            idx = 83 - j; out.append(('spare', idx // 8, 7 - idx % 8))
    return sorted(out)
```

Reverses the handset's page scrambler.

```python
"""VS-N7R2 scrambler primitives (from the vendor note in block 0)."""
import struct
M = 0xffffffff
CC, DD = 0x81d57e39, 0x8687c524
SMASK = (0, 0x1b0cd6eb, 0x363bafd6, 0xd1260481, 0xecd2dd6c, 0x87c1b257, 0xa2cc0b02, 0xbdf8e1ed)
def rotl(x, n): return ((x << n) | (x >> (32 - n))) & M
def mix(s):
    a, b, c, d = s
    for _ in range(4):
        a = (a + b) & M; d = rotl(d ^ a, 9); c = (c + d) & M; b = rotl(b ^ c, 17)
    return a, b, c, d
def unmix(s):
    a, b, c, d = s
    for _ in range(4):
        b = rotl(b, 15) ^ c; c = (c - d) & M; d = rotl(d, 23) ^ a; a = (a - b) & M
    return a, b, c, d
def descramble(buf, s0, s1):
    st = (s0, s1, CC, DD); out = bytearray()
    for o in range(0, len(buf), 16):
        st = mix(st)
        w = struct.unpack_from('<4I', buf, o)
        p = tuple(x ^ y for x, y in zip(w, st))
        out += struct.pack('<4I', *p)
        st = tuple((x + y) & M for x, y in zip(st, p))
    return bytes(out)
def scramble(buf, s0, s1):
    st = (s0, s1, CC, DD); out = bytearray()
    for o in range(0, len(buf), 16):
        st = mix(st)
        p = struct.unpack_from('<4I', buf, o)
        out += struct.pack('<4I', *(x ^ y for x, y in zip(p, st)))
        st = tuple((x + y) & M for x, y in zip(st, p))
    return bytes(out)
def seed_from_first_block(c16, p16):
    s = unmix(tuple(x ^ y for x, y in zip(struct.unpack('<4I', c16), struct.unpack('<4I', p16))))
    return (s[0], s[1]) if s[2:] == (CC, DD) else None
def page_seeds(base, pg, sector):
    s0 = (base + 0x017401f1 * pg) & M
    return s0, rotl(s0, 5) ^ 0xc0aec11f ^ SMASK[sector]
if __name__ == '__main__':
    data = bytes(range(48))
    out = scramble(data, 0x12345678, 0x9abcdef0)
    assert out.hex() == '66b46f699a48cc3d0775d501945414d5207bbc52a582425913af4f306719198f410bd665c55d260ebf6a70c51b7c7a71', out.hex()
    assert descramble(out, 0x12345678, 0x9abcdef0) == data
    print('vendor check vector OK')
```

Reads files, allocation chains, and metadata from the reconstructed NXFS volume.

```python
"""Minimal NXFS reader (layout learned from the vendor sample volume in block 0)."""
import struct, zlib
class NXFS:
    def __init__(self, img):
        self.img = img
        h = struct.unpack_from('<4s15I', img, 0)
        assert h[0] == b'NXF1', h[0]
        (self.version, self.ss, self.total, self.dir_start, self.dir_secs, self.fat_start, self.fat_secs,
         self.fat_banks, self.fat_stride, self.jr_start, self.jr_f1, self.jr_f2, self.jr_f3, self.jr_f4, self.ctime) = h[1:]
        self.label = img[64:72]; self.hcrc = struct.unpack_from('<I', img, 72)[0]
        self.per_bank = self.fat_secs * self.ss // 2
    def sector(self, n):
        return self.img[n * self.ss:(n + 1) * self.ss]
    def fat(self, n):
        bank, e = divmod(n, self.per_bank)
        off = (self.fat_start + bank * self.fat_stride) * self.ss + 2 * e
        return struct.unpack_from('<H', self.img, off)[0]
    def dirents(self):
        out = []
        base = self.dir_start * self.ss
        for i in range(self.dir_secs * self.ss // 64):
            e = self.img[base + 64 * i: base + 64 * i + 64]
            if e == b'\xff' * 64 or e == bytes(64): continue
            typ, flags, parent, first, length, ctime, mtime, crc = struct.unpack_from('<BBHIIIII', e, 0)
            # sample layout: u8 state, u8 kind?, u16 ?, u16 parent ... parse generically below
            out.append((i, e))
        return out
def parse_dirent(e):
    state, kind, parent = struct.unpack_from('<HHH', e, 0)[0], None, None
    a, b, c = struct.unpack_from('<HHH', e, 0)
    first, length, ctime, mtime, crc = struct.unpack_from('<IIIII', e, 4)
    nlen = e[24]; name = e[25:25 + nlen]
    ecrc = struct.unpack_from('<I', e, 60)[0]
    return dict(w0=a, w1=b, first=first, length=length, ctime=ctime, mtime=mtime, crc=crc, name=name, ecrc=ecrc,
                ecrc_ok=zlib.crc32(e[:60]) == ecrc)
```

Rebuilds the filesystem journal's competing record histories.

```python
"""Collect NXFS journal records from every physical copy of the journal logical blocks (3..7)
and organise them by the running CRC32 chain: crc_n = crc32(record_n[0:28], crc_{n-1}).
Records that share a sequence number but differ in content belong to different branches
(histories); the chain tells which predecessor each record extends.

Usage: python3 -I fable_journal.py <fable_decoded_physical.img> <out_journal.csv>
"""
import sys, struct, zlib, collections, csv, datetime
PAGE = 4096
EPOCH = datetime.datetime(2010, 1, 1, tzinfo=datetime.timezone.utc)
def ts(t): return (EPOCH + datetime.timedelta(seconds=t)).strftime('%Y-%m-%d %H:%M:%S')

def collect(path):
    src = open(path, 'rb')
    blocks = {}
    for blk in range(1, 758):
        src.seek((blk * 128 + 1) * PAGE); vd = src.read(32)
        if vd[:4] != b'NXVD' or zlib.crc32(vd[:28]) != struct.unpack_from('<I', vd, 28)[0]: continue
        blocks[blk] = struct.unpack_from('<II', vd, 16)
    recs = collections.defaultdict(list)       # raw32 -> [(blk, bseq, lbn, sector_in_segment, off)]
    for blk, (lbn, bseq) in sorted(blocks.items()):
        if not 3 <= lbn <= 7: continue
        for s in range(20):
            src.seek((blk * 128 + 2 + s) * PAGE); d = src.read(PAGE)
            for o in range(0, PAGE, 32):
                r = d[o:o + 32]
                if r == b'\xff' * 32 or r == bytes(32): continue
                recs[r].append((blk, bseq, lbn, s, o))
    return blocks, recs

def parse(r):
    seq, op, idx, txn, a, b, c, t, crc = struct.unpack('<IHHIIIIII', r)
    return dict(seq=seq, op=op, idx=idx, txn=txn, a=a, b=b, c=c, t=t, crc=crc)

def link(recs):
    """parent[r] = predecessor record (seq-1) that the CRC chain proves, or None."""
    byseq = collections.defaultdict(list)
    for r in recs: byseq[struct.unpack_from('<I', r, 0)[0]].append(r)
    parent = {}
    for r in recs:
        seq, crc = struct.unpack_from('<I', r, 0)[0], struct.unpack_from('<I', r, 28)[0]
        cands = [q for q in byseq.get(seq - 1, []) if zlib.crc32(r[:28], struct.unpack_from('<I', q, 28)[0]) == crc]
        parent[r] = cands[0] if len(cands) == 1 else (None if not cands else cands)
    return byseq, parent

if __name__ == '__main__':
    blocks, recs = collect(sys.argv[1])
    byseq, parent = link(recs)
    print('distinct records', len(recs), 'distinct seqs', len(byseq), 'seq range', min(byseq), max(byseq))
    multi = sorted(s for s, v in byseq.items() if len(v) > 1)
    print('seqs with >1 distinct record', len(multi), (multi[0], multi[-1]) if multi else None)
    orphans = sorted(struct.unpack_from('<I', r, 0)[0] for r, p in parent.items() if p is None)
    amb = [r for r, p in parent.items() if isinstance(p, list)]
    print('records without proven predecessor (chain heads)', len(orphans), orphans[:40], 'ambiguous', len(amb))
    children = collections.defaultdict(list)
    for r, p in parent.items():
        if isinstance(p, bytes): children[p].append(r)
    forks = [(struct.unpack_from('<I', p, 0)[0], len(c)) for p, c in children.items() if len(c) > 1]
    print('fork points (seq of last common record, #children)', sorted(forks))
    tips = sorted(struct.unpack_from('<I', r, 0)[0] for r in recs if r not in children)
    print('chain tips (records with no successor)', tips[:40])
    with open(sys.argv[2], 'w', newline='') as f:
        w = csv.writer(f); w.writerow(('seq', 'op', 'idx', 'txn', 'a', 'b', 'c', 'time', 'time_utc', 'crc', 'parent_crc', 'sources(blk:bseq:lbn:sec:off)'))
        for r in sorted(recs, key=lambda r: (struct.unpack_from('<I', r, 0)[0], r)):
            d = parse(r); p = parent[r]
            w.writerow((d['seq'], d['op'], d['idx'], d['txn'], d['a'], d['b'], '%08x' % d['c'], d['t'], ts(d['t']), '%08x' % d['crc'],
                        '%08x' % struct.unpack_from('<I', p, 28)[0] if isinstance(p, bytes) else '',
                        ' '.join('%d:%d:%d:%d:%d' % s for s in recs[r])))
```

Selects valid block generations and writes the corrected logical volume.

```python
"""Rebuild the logical NXFS volume from the ECC-repaired, descrambled physical image.
Usage: python3 -I fable_rebuild_nxfs.py <fable_decoded_physical.img> <out_latest.img> <out_map.csv>
Each programmed erase block: page 0 = NXEC (erase count, physical block), page 1 = NXVD
(logical block, sequence), pages 2..127 = 126 logical 4096-byte sectors.
"""
import sys, struct, zlib, collections, csv
src = open(sys.argv[1], 'rb')
PAGE = 4096; NBLK = 758; PPB = 126
copies = collections.defaultdict(list); info = {}
bad = []
for blk in range(1, NBLK):
    src.seek(blk * 128 * PAGE); ec = src.read(32)
    src.seek((blk * 128 + 1) * PAGE); vd = src.read(32)
    if ec == b'\xff' * 32 and vd == b'\xff' * 32: continue
    ec_ok = ec[:4] == b'NXEC' and zlib.crc32(ec[:28]) == struct.unpack_from('<I', ec, 28)[0]
    vd_ok = vd[:4] == b'NXVD' and zlib.crc32(vd[:28]) == struct.unpack_from('<I', vd, 28)[0]
    if not (ec_ok and vd_ok):
        bad.append((blk, ec.hex(), vd.hex())); continue
    erase, phys, one = struct.unpack_from('<III', ec, 16)
    lbn, seq, x = struct.unpack_from('<III', vd, 16)
    info[blk] = (erase, phys, one, lbn, seq, x)
    copies[lbn].append((seq, blk))
print('valid NXEC+NXVD blocks', len(info), 'bad/other', len(bad))
for b in bad: print('  bad', b[0], b[1][:64], b[2][:64])
print('phys mismatch', [(b, v[1]) for b, v in info.items() if v[1] != b][:10])
print('NXEC field "one" values', collections.Counter(v[2] for v in info.values()), 'NXVD x', collections.Counter(v[5] for v in info.values()).most_common(3))
nl = max(copies) + 1
print('max lbn', nl - 1, 'distinct lbn', len(copies), 'copies histogram', sorted(collections.Counter(len(v) for v in copies.values()).items()))
LOGICAL = 508
with open(sys.argv[2], 'wb') as out, open(sys.argv[3], 'w', newline='') as mp:
    w = csv.writer(mp); w.writerow(('logical_block', 'physical_block', 'sequence', 'erase_count', 'all_copies(seq:block)'))
    for l in range(LOGICAL):
        opts = sorted(copies.get(l, []), reverse=True)
        if opts:
            seq, blk = opts[0]
            src.seek((blk * 128 + 2) * PAGE); out.write(src.read(PPB * PAGE))
            w.writerow((l, blk, seq, info[blk][0], ' '.join('%d:%d' % o for o in opts)))
        else:
            out.write(b'\xff' * (PPB * PAGE)); w.writerow((l, '', '', '', ''))
print('missing logical blocks', [l for l in range(LOGICAL) if l not in copies], 'lbn>=508', sorted(l for l in copies if l >= LOGICAL))
```

Recovers the relevant deleted captures and reconstructs the two-part transfer.

```python
#!/usr/bin/env python3
"""fable_solve.py - deterministic end-to-end reproducer for "Dead Ringer 1".

    python3 -I fable_solve.py <source.img> [--part1]

Standard library only, plus the system `openssl` binary for the AES step (the same command the
phone logged).  Nothing from the image is executed.  Every stage is checked:

  raw NAND sector --BCH(GF(2^14),t=6) repair--> scrambled sector --ARX descramble--> plaintext
  NXEC/NXVD block headers (CRC32)        -> logical block / write-sequence map
  stale copies of logical block 0        -> rolled-back directory entry of export_2232.bin (CRC32)
  CRC-chained NXFS journal (all copies)  -> fork proof + allocation extents of the files
  file bytes                             -> directory CRC32 (and syslog PUT size)
  REC00018.WAV (rolled-back copy)        -> 50 baud FSK 18.6/19.2 kHz -> "ROOM-118:<code>"
  openssl enc -d -aes-256-cbc -pbkdf2    -> tar.gz, MANIFEST sha256 -> RECEIPT.txt -> flag
"""
import sys, struct, zlib, hashlib, subprocess, tarfile, io, json, math, cmath, collections, re, datetime

HDR, RAWPAGE, PPB, NBLK = 1024, 4320, 128, 758
SEC = 4096                                    # NXFS sector = one NAND page of user data

# ---------------------------------------------------------------- BCH(GF(2^14), t=6)
PRIM, GEN, ECCMASK, GFN, T = 0x60d5, 0x1274d57b05844cb97c47cd, 0x875ecf6d7b2f0f16c9f96, 16383, 6
EXP = [0] * (2 * GFN); LOG = [0] * (GFN + 1)
_x = 1
for _i in range(GFN):
    EXP[_i] = _x; LOG[_x] = _i
    _x <<= 1
    if _x & 0x4000: _x ^= PRIM
for _i in range(GFN, 2 * GFN): EXP[_i] = EXP[_i - GFN]
def _pm(a):
    while a.bit_length() > 84: a ^= GEN << (a.bit_length() - 85)
    return a
T8 = [_pm(b << 84) for b in range(256)]
M84 = (1 << 84) - 1
def bch_rem(data, spare):
    r = 0
    for byte in data:
        r = ((r << 8) & M84) ^ T8[(r >> 76) ^ byte]
    return r ^ (int.from_bytes(spare[:11], 'big') >> 4) ^ ECCMASK
def gmul(a, b): return EXP[LOG[a] + LOG[b]] if a and b else 0
def bch_fix(data, spare):
    """returns (corrected_data, nfixed); raises on an uncorrectable sector"""
    rem = bch_rem(data, spare)
    if not rem: return data, 0
    bits = [j for j in range(84) if rem >> j & 1]
    S = [0] * (2 * T + 1)
    for i in range(1, 2 * T + 1):
        s = 0
        for j in bits: s ^= EXP[(i * j) % GFN]
        S[i] = s
    C = [1] + [0] * (2 * T + 1); B = C[:]; L = 0; m = 1; b = 1
    for n in range(2 * T):
        d = S[n + 1]
        for i in range(1, L + 1): d ^= gmul(C[i], S[n + 1 - i])
        if not d: m += 1; continue
        coef = gmul(d, EXP[GFN - LOG[b]]); Tm = C[:]
        for i in range(0, 2 * T + 2 - m):
            if B[i]: C[i + m] ^= gmul(coef, B[i])
        if 2 * L <= n: L, B, b, m = n + 1 - L, Tm, d, 1
        else: m += 1
    if L > T: raise ValueError('uncorrectable sector')
    terms = [(LOG[C[i]], i) for i in range(L + 1) if C[i]]
    pos = []
    for j in range(4096 + 84):
        v = 0
        for lg, i in terms: v ^= EXP[(lg - i * j) % GFN]
        if not v: pos.append(j)
    if len(pos) != L: raise ValueError('uncorrectable sector')
    d2 = bytearray(data); s2 = bytearray(spare)
    for j in pos:
        if j >= 84: k = 4095 - (j - 84); d2[k >> 3] ^= 0x80 >> (k & 7)
        else: k = 83 - j; s2[k >> 3] ^= 0x80 >> (k & 7)
    if bch_rem(bytes(d2), bytes(s2)): raise ValueError('uncorrectable sector')
    return bytes(d2), L

# ---------------------------------------------------------------- vendor ARX scrambler
M32 = 0xffffffff; CC, DD = 0x81d57e39, 0x8687c524
SMASK = (0, 0x1b0cd6eb, 0x363bafd6, 0xd1260481, 0xecd2dd6c, 0x87c1b257, 0xa2cc0b02, 0xbdf8e1ed)
def rotl(x, n): return ((x << n) | (x >> (32 - n))) & M32
def mix(a, b, c, d):
    for _ in range(4):
        a = (a + b) & M32; d = rotl(d ^ a, 9); c = (c + d) & M32; b = rotl(b ^ c, 17)
    return a, b, c, d
def unmix(a, b, c, d):
    for _ in range(4):
        b = rotl(b, 15) ^ c; c = (c - d) & M32; d = rotl(d, 23) ^ a; a = (a - b) & M32
    return a, b, c, d
def descramble(buf, s0, s1):
    a, b, c, d = s0, s1, CC, DD; out = []
    for w0, w1, w2, w3 in struct.iter_unpack('<4I', buf):
        a, b, c, d = mix(a, b, c, d)
        p0, p1, p2, p3 = w0 ^ a, w1 ^ b, w2 ^ c, w3 ^ d
        out += (p0, p1, p2, p3)
        a, b, c, d = (a + p0) & M32, (b + p1) & M32, (c + p2) & M32, (d + p3) & M32
    return struct.pack('<%dI' % len(out), *out)
assert descramble(bytes.fromhex('66b46f699a48cc3d0775d501945414d5207bbc52a582425913af4f306719198f'
                                '410bd665c55d260ebf6a70c51b7c7a71'), 0x12345678, 0x9abcdef0) == bytes(range(48))

# ---------------------------------------------------------------- flash access
class Flash:
    def __init__(self, path):
        self.f = open(path, 'rb'); self.fixed = collections.Counter(); self.base = {}; self.cache = {}
    def raw(self, p):
        self.f.seek(HDR + p * RAWPAGE); return self.f.read(RAWPAGE)
    def sector(self, raw, i):
        d, n = bch_fix(raw[7 + 528 * i:7 + 528 * i + 512], raw[7 + 528 * i + 512:7 + 528 * i + 528])
        self.fixed[n] += 1; return d
    def seed(self, blk):
        """S0 of page 0 from the known NXEC header start (64-bit c,d check makes it unambiguous)."""
        if blk not in self.base:
            raw = self.raw(blk * PPB)
            if raw == b'\xff' * RAWPAGE or raw[4231:4233] != b'\0\0': self.base[blk] = None
            else:
                c = struct.unpack('<4I', self.sector(raw, 0)[:16])
                s = unmix(c[0] ^ 0x4345584e, c[1] ^ 1, c[2], c[3])
                self.base[blk] = s[0] if s[2:] == (CC, DD) and s[1] == rotl(s[0], 5) ^ 0xc0aec11f else None
        return self.base[blk]
    def page(self, blk, pg, sectors=range(8)):
        key = (blk, pg, tuple(sectors))
        if key not in self.cache:
            raw = self.raw(blk * PPB + pg); s0 = (self.seed(blk) + 0x017401f1 * pg) & M32
            self.cache[key] = b''.join(descramble(self.sector(raw, i), s0, rotl(s0, 5) ^ 0xc0aec11f ^ SMASK[i]) for i in sectors)
        return self.cache[key]

def crc_ok(b): return zlib.crc32(b[:-4]) == struct.unpack('<I', b[-4:])[0]
EPOCH = datetime.datetime(2010, 1, 1, tzinfo=datetime.timezone.utc)
def ts(t): return (EPOCH + datetime.timedelta(seconds=t)).strftime('%Y-%m-%dT%H:%M:%SZ')

def main():
    img = sys.argv[1]; part1 = '--part1' in sys.argv
    fl = Flash(img)
    # 1. block map from NXEC / NXVD headers
    copies = collections.defaultdict(list)            # lbn -> [(bseq, blk)]
    for blk in range(1, NBLK):
        if fl.seed(blk) is None: continue
        ec = fl.page(blk, 0, (0,))[:32]; vd = fl.page(blk, 1, (0,))[:32]
        assert ec[:4] == b'NXEC' and crc_ok(ec) and vd[:4] == b'NXVD' and crc_ok(vd), blk
        assert struct.unpack_from('<I', ec, 20)[0] == blk
        lbn, bseq = struct.unpack_from('<II', vd, 16); copies[lbn].append((bseq, blk))
    for v in copies.values(): v.sort()
    print('[1] %d programmed blocks, %d logical blocks, %d stale copies' % (
        sum(map(len, copies.values())), len(copies), sum(len(v) - 1 for v in copies.values())))
    def lsec(sec, blk): return fl.page(blk, 2 + sec % 126)
    def pick(lbn, W):                                  # earliest physical copy written at/after W
        c = copies[lbn]; newer = [x for x in c if x[0] >= W]
        return (newer[0] if newer else c[-1])[1]

    # 2. journal: every copy of logical blocks 3..7, linked by the running CRC32
    recs = set()
    for lbn in range(3, 8):
        for bseq, blk in copies[lbn]:
            for s in range(20):
                d = lsec(lbn * 126 + s, blk)
                recs.update(d[o:o + 32] for o in range(0, SEC, 32) if d[o:o + 32] not in (b'\xff' * 32, bytes(32)))
    byseq = collections.defaultdict(list)
    for r in recs: byseq[struct.unpack_from('<I', r)[0]].append(r)
    def parent(r):
        seq, crc = struct.unpack_from('<I', r)[0], struct.unpack_from('<I', r, 28)[0]
        c = [q for q in byseq.get(seq - 1, []) if zlib.crc32(r[:28], struct.unpack_from('<I', q, 28)[0]) == crc]
        assert len(c) <= 1; return c[0] if c else None
    forks = sorted(s for s, v in byseq.items() if len(v) > 1)
    fa, fb = sorted(byseq[forks[0]], key=lambda r: struct.unpack_from('<I', r, 24)[0])
    assert parent(fa) == parent(fb) is not None
    print('[2] journal: %d records, seq %d..%d; fork after seq %d (%s): branch A resumes %s, branch B (current) %s' % (
        len(recs), min(byseq), max(byseq), forks[0] - 1, ts(struct.unpack_from('<I', parent(fa), 24)[0]),
        ts(struct.unpack_from('<I', fa, 24)[0]), ts(struct.unpack_from('<I', fb, 24)[0])))
    def extents(idx, crc):
        """walk the proven chain back from the op-4 (set CRC) record to the op-1 (create) record"""
        r = [x for x in recs if struct.unpack_from('<IHH', x)[1:] == (4, idx) and struct.unpack_from('<I', x, 20)[0] == crc]
        assert len(r) == 1; r = r[0]; ext = []; t4 = struct.unpack_from('<I', r, 24)[0]
        while True:
            r = parent(r); assert r is not None, 'journal chain broken'
            seq, op, i, txn, a, b = struct.unpack_from('<IHHIII', r)
            if i != idx: continue
            if op == 2: ext.append((a, b))
            if op == 1: break
        return [s for a, b in reversed(ext) for s in range(a, a + b)], t4

    # 3. directory snapshots (logical block 0, sectors 1..8)
    def dir_of(blk):
        d = b''.join(lsec(1 + i, blk) for i in range(8)); out = {}
        for i in range(len(d) // 64):
            e = d[64 * i:64 * i + 64]
            if e not in (b'\xff' * 64, bytes(64)) and crc_ok(e): out[i] = e
        return out
    snaps = [(bseq, dir_of(blk)) for bseq, blk in copies[0]]
    def name(e): return e[25:25 + e[24]]
    def load(fname, want_dir):
        """file as listed in the directory snapshot `want_dir`; sectors from the journal; CRC32 verified"""
        idx, e = [(i, e) for i, e in want_dir.items() if name(e) == fname][0]
        st, typ, par, first, length, ct, mt, crc = struct.unpack_from('<BBHIIIII', e)
        W = 1 + max([b for b, d in snaps if not (idx in d and d[idx] == e or idx in d and name(d[idx]) == fname and struct.unpack_from('<I', d[idx], 20)[0] == crc)
                     and b < min(b2 for b2, d2 in snaps if d2.get(idx) == e)] or [0])
        secs, t4 = extents(idx, crc); n = math.ceil(length / SEC); assert len(secs) >= n
        data = b''.join(lsec(s, pick(s // 126, W)) for s in secs[:n])[:length]
        assert zlib.crc32(data) == crc, fname
        print('    %-16s idx %3d state %s len %8d created %s crc32 %08x OK (journal extents, copies with bseq>=%d)' % (
            fname.decode(), idx, {1: 'live', 2: 'deleted'}[st], length, ts(ct), crc, W))
        return data

    def fsk(wav):
        """50 baud binary FSK, 18.6 kHz = 0, 19.2 kHz = 1, MSB first; returns the frames found"""
        sr = struct.unpack_from('<I', wav, 24)[0]; n = (len(wav) - 44) // 2
        x = struct.unpack_from('<%dh' % n, wav, 44); spb = sr // 50
        def power(lo, hi, f):
            w = cmath.exp(-2j * cmath.pi * f / sr); z = 0j; ph = 1 + 0j
            for v in x[lo:hi]: z += v * ph; ph *= w
            return abs(z)
        hop = spb // 2
        pw = [power(i, i + hop, 18600) + power(i, i + hop, 19200) for i in range(0, n - hop, hop)]
        thr = max(pw) / 4; frames = []; i = 0
        while i < len(pw):
            if pw[i] < thr: i += 1; continue
            start = i * hop; j = i
            while j < len(pw) and pw[j] >= thr: j += 1
            if j - i >= 100:
                best = max(range(start - hop, start + hop, spb // 40),      # align on the 0x55 preamble
                           key=lambda o: sum(abs(power(o + k * spb, o + (k + 1) * spb, 19200) - power(o + k * spb, o + (k + 1) * spb, 18600)) for k in range(16)))
                nb = round((j * hop - best) / spb); bits = 0
                for k in range(nb):
                    lo = best + k * spb + spb // 5; hi = best + (k + 1) * spb - spb // 5
                    bits = bits << 1 | (power(lo, hi, 19200) > power(lo, hi, 18600))
                frames.append(bits.to_bytes((nb + 7) // 8, 'big') if nb % 8 == 0 else None)
            i = j
        return frames

    def transfer(export, rec, logname, dirsnap, label):
        print('[%s] files of that directory snapshot:' % label)
        enc = load(export, dirsnap); wav = load(rec, dirsnap)
        log = load(logname, dirsnap).decode(); pairing = load(b'pairing.log', dirsnap).decode()
        put = [l for l in log.splitlines() if 'httpc' in l or 'shell' in l or 'authd' in l]
        print('    syslog:'); [print('      ' + l) for l in put]
        assert any('PUT complete %d bytes' % len(enc) in l for l in put)
        print('    pairing.log last line: ' + pairing.strip().splitlines()[-1])
        frames = fsk(wav); assert len(frames) >= 2 and len(set(frames)) == 1 and frames[0][:2] == b'UU', frames
        room, code = frames[0][2:].decode('ascii').split(':')
        print('    %s FSK frame x%d: %r -> ROOM_CODE=%s' % (rec.decode(), len(frames), frames[0][2:].decode(), code))
        assert room in pairing.strip().splitlines()[-1] and enc[:8] == b'Salted__' and re.fullmatch('[0-9A-F]{8}', code)
        tgz = subprocess.run(['openssl', 'enc', '-d', '-aes-256-cbc', '-pbkdf2', '-pass', 'pass:' + code],
                             input=enc, capture_output=True, check=True).stdout
        files = {}
        with tarfile.open(fileobj=io.BytesIO(tgz), mode='r:gz') as t:
            for m in t.getmembers():
                if m.isfile(): files[m.name] = t.extractfile(m).read()
        root = next(iter(files)).split('/')[0]; man = json.loads(files[root + '/MANIFEST.json'])
        assert all(hashlib.sha256(files[root + '/' + k]).hexdigest() == v['sha256'] for k, v in man['files'].items())
        print('    decrypted %s: sha256 %s, tar root %s, MANIFEST sha256 of %d payload files OK' % (
            export.decode(), hashlib.sha256(enc).hexdigest()[:16], root, len(man['files'])))
        receipt = files[root + '/RECEIPT.txt'].decode()
        print('    RECEIPT.txt:'); [print('      ' + l) for l in receipt.strip().splitlines()]
        return receipt

    hidden = [d for b, d in snaps if any(name(e) == b'export_2232.bin' for e in d.values())][-1]
    current = snaps[-1][1]
    assert not any(name(e) == b'export_2232.bin' for e in current.values())
    print('[3] %d directory snapshots (bseq %s); export_2232.bin listed only in rolled-back snapshots %s' % (
        len(snaps), [b for b, _ in snaps], [b for b, d in snaps if any(name(e) == b'export_2232.bin' for e in d.values())]))
    if part1:
        transfer(b'export_2231.bin', b'REC00016.WAV', b'syslog_0310.log', hidden, '4a part 1, 2026-03-10')
    receipt = transfer(b'export_2232.bin', b'REC00018.WAV', b'syslog_0311.log', hidden, '4 part 2, 2026-03-11 (rolled-back timeline)')
    print('[5] BCH repairs on the sectors read: %s' % dict(sorted(fl.fixed.items())))
    flag = re.findall(r'flag\{[^}\n]+\}', receipt)
    assert len(flag) == 1 and 'All received' in receipt
    print('FLAG', flag[0])

if __name__ == '__main__':
    main()
```

Decodes the Wi-Fi beacon timing channel into encrypted transfer frames and acknowledgments.

```python
"""Recover channel-6 traffic from local Dead Ringer capture files. No network access."""
import base64
import csv
import subprocess
from tempfile import TemporaryDirectory
from collections import defaultdict, Counter
from datetime import datetime, timezone
import gzip
import hashlib
import io
import itertools
import lzma
import os
from pathlib import Path
import re
import struct
import tarfile
import zlib
import numpy as np

HERE = Path(__file__).resolve().parent
DR1 = HERE.parent / '01_dead_ringer_1'
DR2 = HERE.parent / '02_dead_ringer_2'
OUT = HERE / 'recovered'
CAPS = DR2 / 'cc3_files'
SESSIONS = ('0304','0310','0312','0312b','0313')
RAW_CRC = {
    'DR1': (0x9012b0ba,0x9c761b16,0x2597495a,0x587a3263,0x8ef66bcd),
    'DR2': (0x5c1a19fb,0xfe1480c2,0xa4d45acd,0xedd013de,0xfe795126),
}
INTERVAL = 102400

def utc(us):
    return datetime.fromtimestamp(int(us)//1000000, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S') + f'.{us%1000000:06d}Z'

def beacons(path):
    raw = path.read_bytes()
    assert raw[:4] == bytes.fromhex('d4c3b2a1') and int.from_bytes(raw[20:24],'little') == 127
    groups = defaultdict(list)
    pos = 24
    while pos < len(raw):
        sec,micro,length,orig = struct.unpack_from('<4I',raw,pos)
        pos += 16
        assert length == orig and pos+length<=len(raw)
        rt = struct.unpack_from('<H',raw,pos+2)[0]
        mac = raw[pos+rt:pos+length]
        pos += length
        if mac[:2]!=b'\x80\x00':
            continue
        seq,tsf,interval = struct.unpack_from('<HQH',mac,22)
        assert interval==100 and mac[36]==0
        groups[mac[10:16],mac[38:38+mac[37]]].append((sec*1000000+micro,seq>>4,tsf))
    return {k:np.array(v,dtype=np.int64).T for k,v in groups.items()}

def chains(path):
    # The mobile senders change address after 3 to 9 seconds. Chain adjacent
    # beacon runs only across a single nominal interval with a small residual.
    runs = [v for v in beacons(path).values() if v.shape[1]<120]
    after = {}
    for i,run in enumerate(runs):
        err = [abs(run[0,0]-prev[0,-1]-INTERVAL) for prev in runs]
        j = int(np.argmin(err))
        if err[j]<7000:
            assert j not in after
            after[j] = i
    used = set()
    for i in range(len(runs)):
        if i in after.values():
            continue
        parts = []
        while True:
            assert i not in used
            used.add(i)
            parts.append(runs[i])
            if i not in after:
                break
            i = after[i]
        yield np.concatenate(parts,axis=1)
    assert len(used)==len(runs)

def timing(t):
    delta = np.diff(t)
    count = np.rint(delta / INTERVAL).astype(int)
    assert 1 <= count.min() <= count.max() <= 3
    # An erasure can span two symbols. Filled positions are provisional.
    residual = delta-INTERVAL*count
    return np.repeat(residual,count),np.repeat(np.arange(len(delta)),count),count

def frames(residual):
    for shift in range(8):
        buf = np.packbits(residual[shift:]>0).tobytes()
        for match in re.finditer(b'\xb5\x85',buf):
            p = match.end()
            if p>=len(buf):continue
            n = buf[p]
            start = shift+8*(p-2)
            if start+8*(3+n)<=len(residual):
                yield start,buf[p+1:p+1+n]

def phone_rows(case,index,path):
    assert zlib.crc32(path.read_bytes()) == RAW_CRC[case][index]
    packets = []
    acks = {}
    for j,(t,q,h) in enumerate(chains(path)):
        residual,indices,count = timing(t)
        sync = []
        for p,v in sorted(frames(residual)):
            typ = v[:2]
            if typ not in (b'AC',b'SY',b'Sa'): continue
            n = indices[p]
            stop = n+8*(3+len(v))
            assert np.all(count[n:stop]==1)
            assert min(abs(residual[p:p+stop-n]))>100
            if typ == b'SY':
                assert re.fullmatch(rb'SYNC ch=6 up=\d+-*',v)
                sync.append(t[n]//1000000-int(v[13:].rstrip(b'-')))
            elif typ == b'AC':
                m = re.fullmatch(rb'ACK ([0-9a-f]{8}) len=96 (?:code=([0-9a-f]{8}))?',v)
                assert m and m[1] not in acks
                acks[m[1]] = (j,t[n],(m[2] or b'').decode())
            else:
                assert len(v)==96 and v.startswith(b'Salted__')
                packets.append((j,t[n],t[stop],v,sync))
        assert 2<=len(sync)<=3 and max(sync)-min(sync)<=1
    assert len(packets)==4
    for j,t,end,v,sync in sorted(packets,key=lambda p:p[1]):
        ident = v[8:12].hex()
        a,ts,code = acks.pop(ident.encode(),('','',''))
        if ts!='':
            assert a!=j and ts>end
        filename = f'{case}_{SESSIONS[index]}_{ident}.bin'
        (OUT / filename).write_bytes(v)
        yield dict(phone=case,session=SESSIONS[index],sender=j,first_beacon=utc(t),
                   final_beacon=utc(end),radio_id=ident,ack_sender=a,
                   ack_first_beacon=utc(ts) if ts!='' else '',ack_code=code,
                   sync_epoch_utc=utc(int(np.median(sync))*1000000)[:19]+'Z',
                   file=filename,sha256=hashlib.sha256(v).hexdigest())
    assert not acks

def relay_channel(day,crc):
    path=CAPS / f'cc3_rl_{day}.cap'
    data=path.with_suffix('.cap.gz').read_bytes()
    assert zlib.crc32(data)==crc and gzip.decompress(data)==path.read_bytes()
    (stream,)=[v for (_,name),v in beacons(path).items() if name==b'Veyra-Relay']
    return stream

def valid(v):
    return len(v)>=6 and zlib.crc32(v[:-4])==int.from_bytes(v[-4:],'little')

def assemble(parts,total):
    chunks={}
    for v in parts:
        if not valid(v) or v[1]!=total:continue
        assert 1<=v[0]<=total and chunks.setdefault(v[0],v[2:-4])==v[2:-4]
    assert len(chunks)==total
    return b''.join(chunks[i] for i in range(1,total+1))

def log():
    t,_,_=relay_channel('0312',3993455344)
    residual,_,_=timing(t)
    # Use repeated transmissions to discard damaged copies.
    return assemble((v for _,v in frames(residual)),34)

def archive():
    t,q,_=relay_channel('0331',2060425987)
    _,_,count=timing(t)
    # Here each sequence number carries one nibble. Restore missing slots
    # before packing bytes, using the stored CRC to disambiguate erasures.
    assert count.max()==2
    slots=np.r_[np.repeat(q[:-1],count),q[-1]]
    digits=''.join('%x'%(x%16) for x in slots)
    missing=np.cumsum(count)[count==2]-1
    def chunks():
        for m in re.finditer('b585',digits):
            p=m.end()
            if p+2>len(digits):continue
            n=int(digits[p:p+2],16)
            p+=2
            if p+2*n>len(digits):continue
            s=list(digits[p:p+2*n])
            lost=[k-p for k in missing if p<=k<p+2*n]
            for x in itertools.product('0123456789abcdef',repeat=len(lost)):
                for k,y in zip(lost,x):s[k]=y
                v=bytes.fromhex(''.join(s))
                if valid(v):
                    yield v
                    break
    return lzma.decompress(assemble(chunks(),58))

def signed_ack():
    pub = (DR2/'relay_pub.asc').read_bytes()
    mail = (DR2/'relay_ack_repaired.eml').read_bytes()
    assert zlib.crc32(pub)==0x5b1fd3e5 and zlib.crc32(mail)==0x91c66e79
    data = mail[mail.index(b'-----BEGIN PGP SIGNED MESSAGE-----'):]
    armor = b''.join(x for x in pub.splitlines() if re.fullmatch(rb'[A-Za-z0-9+/]+={0,2}',x))
    with TemporaryDirectory(dir=HERE) as work:
        keyring = Path(work)/'public.gpg'
        keyring.write_bytes(base64.b64decode(armor,validate=True))
        verified = subprocess.run(['gpgv','--homedir',work,'--keyring',str(keyring),
                                   '--status-fd','1','-'],input=data,capture_output=True,
                                  check=True,timeout=10)
        assert b'VALIDSIG' in verified.stdout
    body=data.split(b'-----BEGIN PGP SIGNATURE-----')[0]
    m = re.search(rb'Package (VX-\d+) was acknowledged on channel 6\.\s+ACK code ([a-f0-9]{8})',body)
    return m.groups()


def main():
    os.umask(0o077)
    OUT.mkdir(exist_ok=True)
    rows=[]
    for case,paths in [('DR1',[DR1/'opus_out'/f'opus_cap{day}.pcap' for day in SESSIONS]),
                       ('DR2',sorted(CAPS.glob('cc3_wlan0_*.pcap')))]:
        assert len(paths)==5
        for index,path in enumerate(paths):
            rows.extend(phone_rows(case,index,path))
    with (OUT/'transfers.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    for case in ('DR1','DR2'):
        r=[x for x in rows if x['phone']==case]
        print(case,len(r),'messages,',sum(bool(x['ack_first_beacon']) for x in r),'acknowledged')
    (OUT/'0312-relayd.log').write_bytes(log())
    with tarfile.open(fileobj=io.BytesIO(archive())) as tar:
        for name in ('relayd.log','receipts.csv'):
            (OUT/('0331-'+name)).write_bytes(tar.extractfile(name).read())
    with (OUT/'0331-receipts.csv').open() as f:
        receipts=list(csv.DictReader(f))
    assert len(receipts)==len(set(r['id'] for r in receipts))==48
    print('Receipt formats',dict(Counter(r['format'] for r in receipts)))
    assert not ({r['id'] for r in receipts} & {r['radio_id'] for r in rows if r['phone']=='DR2'})
    package,code=signed_ack()
    (match,)=[r for r in rows if r['phone']=='DR2' and r['ack_code']==code.decode()]
    print(package.decode(),match['first_beacon'],match['radio_id'],match['ack_first_beacon'])
if __name__=='__main__':
    main()
```

Aligns ultrasonic labels with the recovered radio messages.

```python
"""Align acoustic onset times with channel changes, without exporting label text."""
import csv
import os
import zlib

import numpy as np
from scipy.signal import fftconvolve, find_peaks, butter, sosfilt
from recover import DR1, DR2, OUT, SESSIONS, CAPS, chains

FILES = {
    'DR1': [
        DR1/'astra_ultra_0304.secret.wav',
        DR1/'opus_rec17_REC00017_0310_crcmatch.wav',
        DR1/'opus_out/opus_REC00019_0312_verified.wav',
        DR1/'astra_ultra_0312b.secret.wav',
        DR1/'astra_ultra_0313.secret.wav',
    ],
    'DR2': [DR2/f'dr2_daybreak_{name}.secret.wav' for name in
            ('march04', 'REC00017', 'march12a', 'march12b', 'march13')],
}
CRCS = {
    'DR1': (0x7a02b685,0xd75687c0,0xace3a957,0xa7a65369,0xec93083c),
    'DR2': (0xc95dffc8,0xe8ce44d1,0xe8a42413,0x5d4c0b8a,0xa0269b7d),
}

def times(case, i):
    raw = FILES[case][i].read_bytes()
    assert zlib.crc32(raw) == CRCS[case][i]
    audio = np.frombuffer(raw[44:],'<i2').astype(np.float32)
    audio = sosfilt(butter(5,17000,fs=44100,btype="highpass",output="sos"),audio).astype(np.float32)
    template = audio[132800:140800]
    corr = fftconvolve(audio,template[::-1],mode='valid')/(template @ template)
    onset = find_peaks(corr,distance=12000,height=.60)[0][1:]-500
    dist = np.abs(onset[None,:]-onset[:,None])
    isolated = np.sum(dist<66000,axis=1)==1
    assert isolated.sum()==48
    return onset[isolated]/44100, onset[~isolated]/44100

def fit(hops, audio):
    # The recordings start about 150 seconds into the 420-second PCAP.
    # A single straight clock fit must work across 12 independent chirps.
    best = (0,0,0)
    for rate in (1.,0.9969):
        diffs = hops[:,None]-rate*audio
        z = np.sort(diffs[(diffs>146)&(diffs<154)])
        counts = np.searchsorted(z,z+.004)-np.arange(len(z))
        idx = counts.argmax()
        if counts[idx] > best[0]:
            best = (counts[idx],rate,np.median(z[idx:idx+counts[idx]]))
    matches, rate, offset = best
    if matches < 12:
        return None
    assert matches==12
    x,y=np.where(np.abs(hops[:,None]-rate*audio-offset)<.004)
    assert len(set(y))==len(set(x))==12
    rate,offset=np.polyfit(audio[y],hops[x],1)
    errors = hops[x]-rate*audio[y]-offset
    return rate,offset,y,np.max(abs(errors))*1e3

def main():
    os.umask(0o077)
    rows=[]
    for case in FILES:
        for i,session in enumerate(SESSIONS):
            path = (DR1/'opus_out'/f'opus_cap{session}.pcap' if case=='DR1' else
                    sorted(CAPS.glob('cc3_wlan0_*.pcap'))[i])
            audio,overlaps = times(case,i)
            channels = list(chains(path))
            start = min(t[0] for t,q,h in channels)
            found = []
            repeats = []
            for sender,(t,q,h) in enumerate(channels):
                # TSF resets at the boundary of each short-lived BSSID.
                hops = (t[np.r_[True,np.diff(h)<0]]-start)/1e6
                result=fit(hops,audio)
                if result is None:
                    continue
                rate,offset,y,worst=result
                found.extend(y)
                extra=[p for p in overlaps if np.min(abs(hops-rate*p-offset))<.004]
                repeats.extend(extra)
                rows.append([case,session,sender,len(y),len(extra),round(offset,5),
                             round((rate-1)*1e6,2),round(worst,3)])
            assert sorted(found)==list(range(48))
            assert sorted(repeats)==sorted(overlaps)
            print(case,session,len(found),'isolated,',len(repeats),'overlapping')
    with (OUT/'acoustic.csv').open('w',newline='') as out:
        w=csv.writer(out)
        w.writerow(['phone','session','sender','isolated','overlapping','offset_s',
                    'rate_ppm','max_error_ms'])
        w.writerows(rows)

if __name__=='__main__':
    main()
```

Checks the handset's candidate passphrase construction against a known message.

```python
"""Bounded DR1 phone-message passphrase check; no network or flag submission."""
import hashlib
import json
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = Path(__file__).resolve().parent
EXPORT = HERE.parent / "01_dead_ringer_1/fable_work/fable_files_latest/deleted_diag__export_2231.bin"
TARGET = HERE / "recovered/DR1_0310_b4bce404.bin"
LABELS = HERE / "dr1_0310_aligned_labels.secret.json"


def evp(password, salt, digest):
    out = b""
    block = b""
    while len(out) < 48:
        block = hashlib.new(digest, block + password + salt).digest()
        out += block
    return out[:32], out[32:48]


def decrypt(data, password, kdf):
    assert data[:8] == b"Salted__" and len(data) >= 32 and len(data) % 16 == 0
    salt = data[8:16]
    if kdf.startswith("pbkdf2-"):
        keyiv = hashlib.pbkdf2_hmac(kdf[7:], password.encode(), salt, 10_000, 48)
        key, iv = keyiv[:32], keyiv[32:]
    else:
        key, iv = evp(password.encode(), salt, kdf[4:])
    raw = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor().update(data[16:])
    n = raw[-1]
    if not 1 <= n <= 16 or raw[-n:] != bytes([n]) * n:
        return None
    return raw[:-n]


def candidates(labels):
    site = "UMA93"
    room = "7F3A91C2"
    earlier = "PQCZKJ"
    sent = "2026-03-10T22:25:23Z"
    out = {}
    for order_name, seq in (
        ("chronological", labels),
        ("reverse", list(reversed(labels))),
    ):
        for sep in ("", "|", "-", ":"):
            out[f"{order_name} all sep={sep!r}"] = sep.join(seq)
            out[f"{order_name} site+all sep={sep!r}"] = site + sep + sep.join(seq)
    for i, label in enumerate(labels):
        forms = {
            "label": label,
            "site+label": site + label,
            "site|label": site + "|" + label,
            "site-label": site + "-" + label,
            "site:label": site + ":" + label,
            "room+label": room + label,
            "room|label": room + "|" + label,
            "site|room|label": site + "|" + room + "|" + label,
            "site|sent|label": site + "|" + sent + "|" + label,
            "sent|label": sent + "|" + label,
            "earlier+label": earlier + label,
        }
        out.update({f"label[{i}] {name}": value for name, value in forms.items()})
    # The relay's own format example uses a sender stamp with its fractional
    # seconds dropped. These four source timestamps bound the obvious DR1
    # interpretations without searching a time window.
    stamps = {
        "first": "2026-03-10T22:25:23Z",
        "final": "2026-03-10T22:26:45Z",
        "ack": "2026-03-10T22:26:57Z",
        "boot": "2026-02-01T07:05:05Z",
    }
    for stamp_name, stamp in stamps.items():
        for i, label in enumerate(labels):
            out[f"{stamp_name} label[{i}] stamp|label"] = stamp + "|" + label
            out[f"{stamp_name} label[{i}] site|stamp|label"] = site + "|" + stamp + "|" + label
            out[f"{stamp_name} label[{i}] stamp+label"] = stamp + label
    out["vault site+earlier"] = site + earlier
    out["vault site|earlier"] = site + "|" + earlier
    return out


def main():
    synthetic = b"DR1 PHONE CONTROL: rk=known; payload is readable ASCII. End.\n" + b"x" * 10
    sealed = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-md", "sha256",
         "-salt", "-pass", "pass:bounded-phone-control"],
        input=synthetic, capture_output=True, check=True,
    ).stdout
    assert len(sealed) == 96 and decrypt(sealed, "bounded-phone-control", "pbkdf2-sha256") == synthetic
    assert decrypt(sealed, "wrong-phone-control", "pbkdf2-sha256") is None
    source = EXPORT.read_bytes()
    assert len(source) == 5_807_520 and source[:8] == b"Salted__"
    # One CBC block is enough to check the known gzip magic; padding is
    # checked only for complete 96-byte phone messages below.
    def first4(data, password):
        salt = data[8:16]
        keyiv = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 10_000, 48)
        return Cipher(algorithms.AES(keyiv[:32]), modes.CBC(keyiv[32:])).decryptor().update(data[16:32])[:4]
    assert first4(source, "7F3A91C2") == b"\x1f\x8b\x08\x00"
    assert first4(source, "wrong-room-code") != b"\x1f\x8b\x08\x00"

    data = TARGET.read_bytes()
    assert len(data) == 96 and data[:12] == b"Salted__" + bytes.fromhex("b4bce404")
    labels = [label for _, label in json.loads(LABELS.read_text())["3"]]
    assert len(labels) == len(set(labels)) == 12
    tries = candidates(labels)
    kdflist = ("pbkdf2-sha256", "pbkdf2-sha1", "evp-md5", "evp-sha256")
    hits = []
    padding_hits = 0
    for name, password in tries.items():
        for kdf in kdflist:
            plain = decrypt(data, password, kdf)
            if plain is None:
                continue
            padding_hits += 1
            if all(9 <= b <= 13 or 32 <= b <= 126 for b in plain):
                hits.append((name, kdf, plain))
    print("control_openssl_96byte_roundtrip", True,
          "control_export_pbkdf2_sha256_gzip", True)
    print("target", TARGET.name, "labels", len(labels), "password_forms", len(tries),
          "kdfs", len(kdflist), "padding_hits", padding_hits, "printable_hits", len(hits))
    for name, kdf, plain in hits:
        print("candidate", name, kdf, repr(plain))


if __name__ == "__main__":
    main()
```

Replays the authenticated DR2 message sequence with its acoustic labels.

```python
"""Replay CRC/SHA-verified DR2 radio envelopes with aligned acoustic labels.

The private JSON output includes plaintext and is created with mode 0600.
Run from this directory with ``python3 -B dr2_stateful_replay_2322.py``.
"""

import csv
import hashlib
import json
import os
from pathlib import Path
import re
import zlib

import numpy as np

import acoustic
from dr1_phone_kdf_probe import decrypt
import recover


HERE = Path(__file__).resolve().parent
LABEL_SOURCE = recover.DR2 / "dr_intersection_ultra_labels.secret.json"
PRIVATE_OUTPUT = recover.OUT / "dr2_stateful_replay_2322.secret.json"
INITIAL_SUFFIX = "PQCZKJ"
IDENTITY_ORDER = list(range(1, 13))


def load_records():
    rows = list(csv.DictReader((recover.OUT / "transfers.csv").open()))
    records = []
    for row in rows:
        if row["phone"] != "DR2":
            continue
        frame = (recover.OUT / row["file"]).read_bytes()
        assert len(frame) == 96 and frame[:12] == b"Salted__" + bytes.fromhex(row["radio_id"])
        assert hashlib.sha256(frame).hexdigest() == row["sha256"]
        row["frame"] = frame
        records.append(row)
    assert len(records) == 20
    return records


def aligned_labels(rows):
    source = json.loads(LABEL_SOURCE.read_text())
    repeats = json.loads((recover.OUT / "dr2_overlap_sender_map.secret.json").read_text())
    assert len(source) == 5
    result = {}
    for index, session in enumerate(recover.SESSIONS):
        assert source[index]["session"] == index
        path = sorted(recover.CAPS.glob("cc3_wlan0_*.pcap"))[index]
        assert zlib.crc32(path.read_bytes()) == recover.RAW_CRC["DR2"][index]
        onset, _ = acoustic.times("DR2", index)  # checks complete WAV CRC
        assert len(onset) == 48
        found = {}
        for entry in source[index]["labels"]:
            t = entry["sample"] / 44100
            nearest = int(np.argmin(abs(onset - t)))
            if abs(onset[nearest] - t) < .00001:
                assert nearest not in found
                found[nearest] = entry["label"]
        assert len(found) == 48
        channels = list(recover.chains(path))
        start = min(t[0] for t, _, _ in channels)
        used = []
        for row in (r for r in rows if r["session"] == session):
            sender = int(row["sender"])
            t, _, tsf = channels[sender]
            hops = (t[np.r_[True, np.diff(tsf) < 0]] - start) / 1e6
            fitted = acoustic.fit(hops, onset)
            assert fitted is not None
            _, _, indices, error_ms = fitted
            assert len(indices) == 12 and error_ms < .02
            first_onset = {found[int(i)]: float(onset[int(i)]) for i in indices}
            for entry in repeats:
                if entry["session"] != session or entry["sender"] != sender:
                    continue
                label = entry["label"]
                assert label in first_onset
                first_onset[label] = min(first_onset[label], entry["audio_s"])
            labels = sorted(first_onset, key=first_onset.get)
            assert len(labels) == len(set(labels)) == 12
            result[row["radio_id"]] = labels
            used.extend(int(i) for i in indices)
        assert sorted(used) == list(range(48))
    assert len(result) == 20
    return result


def open_record(row, labels, suffix, order):
    assert sorted(order) == IDENTITY_ORDER and len(suffix) == 6
    password = "".join(labels[i - 1] for i in order) + suffix
    assert len(password) == 78
    return decrypt(row["frame"], password, "pbkdf2-sha256")


def run():
    os.umask(0o077)
    rows = load_records()
    labels = aligned_labels(rows)
    # Seed state from the vault. Each completed package updates the next session.
    report = []
    suffix = INITIAL_SUFFIX
    order = IDENTITY_ORDER
    for session in recover.SESSIONS:
        session_report = []
        for row in (r for r in rows if r["session"] == session):
            p = open_record(row, labels[row["radio_id"]], suffix, order)
            record = {
                "session": row["session"], "radio_id": row["radio_id"],
                "sender": int(row["sender"]), "first_beacon": row["first_beacon"],
                "final_beacon": row["final_beacon"],
                "ack_sender": row["ack_sender"],
                "ack_first_beacon": row["ack_first_beacon"],
                "sha256": row["sha256"], "labels": labels[row["radio_id"]],
                "suffix": suffix, "order": order,
                "plaintext": p.decode("ascii") if p is not None else None,
            }
            session_report.append(record)
            report.append(record)
        # A package changes state only after every part has an ACK. Preserve
        # its input order and check that any new order is a full permutation.
        packages = {}
        for entry in session_report:
            plain = entry["plaintext"]
            if plain is None:
                continue
            match = re.match(r"PKG (VX-\d+) (\d+)/(\d+) ", plain)
            if match:
                pkg, part, total = match.group(1), int(match.group(2)), int(match.group(3))
                packages.setdefault(pkg, []).append((part, total, entry))
        for pkg, parts in packages.items():
            expected = parts[0][1]
            if (len(parts) != expected or sorted(p for p, _, _ in parts) != list(range(1, expected + 1))
                    or not all(e["ack_sender"] for _, _, e in parts)):
                continue
            parts.sort(key=lambda item: item[0])
            contents = " ".join(e["plaintext"] for _, _, e in parts)
            new_suffix = re.search(r"append=([A-Za-z0-9]{6})", contents)
            new_order = re.search(r"order=((?:\d+,){11}\d+)", contents)
            if new_suffix:
                suffix = new_suffix.group(1)
            if new_order:
                order = [int(value) for value in new_order.group(1).split(",")]
                assert sorted(order) == IDENTITY_ORDER
            print("COMPLETED", session, pkg, "next_suffix", suffix, "next_order", order)
    PRIVATE_OUTPUT.write_text(json.dumps(report, indent=2) + "\n")
    PRIVATE_OUTPUT.chmod(0o600)
    for entry in report:
        if entry["plaintext"] is not None:
            print(entry["session"], entry["radio_id"], "ACK" if entry["ack_sender"] else "UNACK",
                  repr(entry["plaintext"]))
    print("replay hits", sum(e["plaintext"] is not None for e in report), "/", len(report))
    print("private output", PRIVATE_OUTPUT)


if __name__ == "__main__":
    run()
```

**Flag:** `flag{th3_d3sk_ph0n3_kn3w_b3f0r3_s3cur1ty_d1d}`
