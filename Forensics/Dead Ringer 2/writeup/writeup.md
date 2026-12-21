# Writeup — Dead Ringer 2 (Forensics, 499 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Forensics / Dead Ringer 2 — 499 pts, 31 solves · [`../description.md`](../description.md)
- **Handout:** none shipped with the challenge (see `../description.md` for any external links)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The second handset image asks the same delivery question but requires receiver-side proof. The March 15 handover and signed email support a receipt that authenticates but is rejected by the scoreboard.

## Solution

The NAND recovery and radio decoder are the same basic route as Part 1, with separate records and keys. The relay log adds 48 sealed receipt rows. Its format-2 password is `key|seen|ack|words|site`, followed by 4,831,838,208 modular squarings before an AES-GCM key can be derived. One completed squaring chain can test every row, but a wrong password still costs the whole chain.

Several rows authenticated. The first `VX-0436` retry receipt, using the practice voice words, carried a rejected flag. A `VX-0442` receipt using the March 15 signed ACK, alternate words and `A3TXE` also authenticated but was rejected. The accepted row was `2a61048f`, another format-2 receipt for the successful `VX-0436` retry. It used the alternate five spoken words and the earlier handwritten site code `EXH7N`. AES-GCM verified the row before the flag was submitted, and CTFd accepted it.

The scripts below reconstruct the radio evidence, replay the message state and open the relay rows. The VDF opener checkpoints its work, so an interruption does not throw away hours of squaring.

**Process**

1. Reconstruct this handset separately. It uses the same page geometry, BCH generator and NXFS layout, but different scrambler state, block generations and directory records. Correct the damaged sectors, then use older allocation tables and committed journal runs to recover five capture/WAV pairs. Verify gzip and audio CRCs; preliminary mixed-generation audio gave misleading fragments.
2. Track five interleaved radio streams rather than the four used in Part 1. Split radiotap from each PCAP packet, group short-lived beacons by BSSID and join groups whose boundary is one 102,400-microsecond interval apart. Decode the interval residuals and scan for `b585` records. A 96-byte `Salted__` record is a message; a separate ACK may arrive on another radio.
3. Detect audio chirps with a 7,000-sample minimum separation so overlapping bursts are retained. A symbol is a pair chosen from sixteen ultrasonic frequencies near 17.8 kHz. Four symbols spell `FlS8`; the following twelve Base64 symbols encode a checked six-character fragment. Align burst times with BSSID changes to assign twelve fragments to each radio, replacing collided fragments only with their clean repeats.
4. Open messages using the handset's AES-256-CBC/PBKDF2 passphrase construction: concatenate fragments in the current order and append the current six-character suffix. Advance the order and suffix only when every part of a package has an ACK. The incomplete first `VX-0436` attempt leaves the prior state in force; the later retry updates it.
5. Correct the phone clock by comparing `SYNC` timestamps with uptime counters. The offset is again 171,372 seconds. The `VX-0436` retry and `VX-0442` transmission both occur while node7 is badged in, so badge presence alone does not choose the final receipt.
6. Recover the relay archive from a separate March 31 capture. Its beacon intervals are ordinary; the low four bits of each absolute 802.11 sequence number carry hexadecimal digits. Parse `b585` chunks, validate their CRC32s and concatenate all 58 numbered payloads. The XZ digest verifies before decompression into a tar containing the relay log and 48 sealed receipt rows.
7. Read the relay log's format-2 field rules. The password is `key|seen|ack|words|site`: concatenate `rk` values in part order; take the corrected time of part one's first beacon without fractions; use the final part's ACK code; keep the five spoken words in order; use the site code active at transmission. There are literal vertical bars and single spaces, with no trailing newline.
8. Recover the word and site evidence. The practice voice recording identifies one five-word sequence; the longer handover recording contains an alternate sequence. Plotting x/y pairs from retained touch traces gives `UMA93`, `EXH7N` and `A3TXE`. The earlier `EXH7N` code is the one that opens the accepted retry receipt.
9. For each candidate password, SHA-512 its exact bytes, reduce the digest modulo the relay's 2048-bit `n`, then square the result modulo `n` exactly 4,831,838,208 times. The relay's 33,554,432-step self-test checks the implementation. For each row, derive its AES-GCM key from the final 256-byte value and that row's salt; a valid tag is necessary but does not by itself identify the intended row.
10. The practice-word receipt for `VX-0436` and the signed-email `VX-0442` receipt both authenticate but their flags were rejected. Row `2a61048f` authenticates for the successful `VX-0436` retry when the alternate words and `EXH7N` are used. Its flag was accepted. The receipt row ID, tag, corrected beacon time, ACK and package state together distinguish it from the decoys.

| Candidate                       | Words and site                                  | Result                           |
| ------------------------------- | ----------------------------------------------- | -------------------------------- |
| `VX-0436` retry, first receipt  | `ribbon garden marble blanket thunder`, `EXH7N` | AES-GCM valid; platform rejected |
| `VX-0442` signed-email receipt  | Alternate words, `A3TXE`                        | AES-GCM valid; platform rejected |
| `VX-0436` retry, row `2a61048f` | `pepper pencil candle saddle basket`, `EXH7N`   | AES-GCM valid; platform accepted |

The relay archive uses a different beacon field from the mesh messages. After removing radiotap, the low nibble of each beacon's absolute 802.11 sequence number is one hexadecimal digit; missing beacon positions must be preserved before searching for `b585`.

```python
seq = int.from_bytes(frame[22:24], "little") >> 4
hex_digit = format(seq & 15, "x")
```

These five fields open the accepted row. Write their UTF-8 bytes without a trailing newline before running the VDF code.

```python
from pathlib import Path
pw = '6xTv6BTMtUWF|2026-03-14T21:42:16Z|c309dadf|pepper pencil candle saddle basket|EXH7N'
Path('receipt_pw.bin').write_bytes(pw.encode())
```

Performs the sequential receipt computation with resumable checkpoints.

```python
"""Resumable single-core relay receipt opener. Offline; no platform requests.

For a real candidate, write the exact UTF-8 `pw` bytes (no newline) to a
mode-0600 file in this directory and run `python3 receipt_vdf_probe.py
--pw-file ...`. The relay protocol and the 48 ciphertext rows are recovered
from challenge captures; their contents remain untrusted until GCM validates.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gmpy2 import mpz, powmod

HERE = Path(__file__).resolve().parent
REC = HERE / 'recovered'
FULL_STEPS = 4_831_838_208


def square_chunk(y, n, count, backend):
    if backend == 'gmp':
        return powmod(y, mpz(1) << count, n)
    assert backend == 'openssl'
    helper = HERE / 'vdf_bn_chunk'
    assert helper.is_file(), 'compile vdf_bn_chunk.cpp with g++ -O3 -lcrypto first'
    # Keep the password-derived intermediate out of argv and terminal output.
    payload = f'{int(n):x}\n{int(y):x}\n{count}\n'
    result = subprocess.run([str(helper)], input=payload, text=True,
                            capture_output=True, check=True)
    value = mpz(int(result.stdout.strip(), 16))
    assert 0 <= value < n
    return value


def relay_log():
    return (REC / '0331-relayd.log').read_bytes()


def modulus(log):
    m = re.search(rb'seal n=([0-9a-f]+)', log)
    assert m
    n = mpz(int(m[1], 16))
    assert n.bit_length() == 2048
    return n


def save_private(path, data):
    os.umask(0o077)
    tmp = path.with_name(path.name + '.tmp')
    with tmp.open('w') as out:
        os.chmod(tmp, 0o600)
        json.dump(data, out, separators=(',', ':'))
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp, path)


def target(args, log):
    if args.selftest:
        sample = re.search(rb'selftest t=2\^25 pw=(.*?) salt=(\w+) data=(\w+)', log)
        assert sample
        pw, salt, blob = sample.groups()
        assert b'|' in pw
        return pw, 1 << 25, [('selftest', 2, bytes.fromhex(salt.decode()), bytes.fromhex(blob.decode()))]
    assert args.pw_file is not None
    path = Path(args.pw_file).resolve()
    assert path.is_file() and HERE in path.parents
    pw = path.read_bytes()
    assert pw and not pw.endswith((b'\n', b'\r'))
    with (REC / '0331-receipts.csv').open(newline='') as src:
        rows = list(csv.DictReader(src))
    assert len(rows) == 48 and len({r['id'] for r in rows}) == 48
    return pw, FULL_STEPS, [(r['id'], int(r['format']), bytes.fromhex(r['salt']),
                             bytes.fromhex(r['data'])) for r in rows]


def run(args):
    log = relay_log()
    n = modulus(log)
    pw, steps, rows = target(args, log)
    digest = hashlib.sha256(pw).hexdigest()
    nhash = hashlib.sha256(int(n).to_bytes(256, 'big')).hexdigest()
    state = (REC / ('receipt_vdf_selftest.secret.json' if args.selftest else
                    f'receipt_vdf_{digest[:16]}.secret.json'))
    x = mpz(int.from_bytes(hashlib.sha512(pw).digest(), 'big')) % n
    if state.exists():
        saved = json.loads(state.read_text())
        assert saved['pw_sha256'] == digest and saved['n_sha256'] == nhash
        assert saved['steps'] == steps and 0 <= saved['done'] <= steps
        y = mpz(int(saved['y'], 16))
        done = int(saved['done'])
    else:
        y, done = x, 0
    if not args.selftest:
        print('full VDF candidate SHA256', digest, 'receipt rows', len(rows),
              'resuming at', done, flush=True)
    start = time.monotonic()
    initial_done = done
    while done < steps:
        until = min(steps, done + args.checkpoint_step)
        # Both backends compute y^(2^k) mod n, exactly k modular squarings.
        y = square_chunk(y, n, until - done, args.backend)
        done = until
        save_private(state, dict(pw_sha256=digest, n_sha256=nhash, steps=steps,
                                 done=done, y=format(int(y), 'x')))
        print('squarings', done, '/', steps, 'session_squarings_per_sec',
              round((done - initial_done) / max(time.monotonic() - start, 1e-9)),
              flush=True)
    base = int(y).to_bytes(256, 'big')
    hits = []
    for row_id, fmt, salt, blob in rows:
        assert len(salt) == 16 and len(blob) >= 16
        key = hashlib.sha256(base + salt).digest()
        try:
            plain = AESGCM(key).decrypt(bytes(12), blob, None)
        except Exception:
            continue
        hits.append(dict(id=row_id, format=fmt, plaintext_sha256=hashlib.sha256(plain).hexdigest(),
                         plaintext_hex=plain.hex()))
    if args.selftest:
        assert len(hits) == 1 and bytes.fromhex(hits[0]['plaintext_hex']).startswith(b'RECEIPT TEST format 2 ok')
        print('SELFTEST_OK format2 checkpointed VDF + GCM', flush=True)
    else:
        if hits:
            result = REC / f'receipt_vdf_{digest[:16]}_hits.secret.json'
            save_private(result, hits)
        print('GCM_VALID_ROWS', len(hits), flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--pw-file')
    ap.add_argument('--checkpoint-step', type=int, default=10_000_000)
    ap.add_argument('--backend', choices=('gmp', 'openssl'), default='gmp')
    args = ap.parse_args()
    assert args.checkpoint_step > 0
    run(args)
```

**Flag:** `flag{1t_n3v3r_r4ng_1t_0nly_k3pt_t1m3}`
