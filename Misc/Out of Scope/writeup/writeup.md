# Writeup — Out of Scope (Misc, 391 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Misc / Out of Scope — 391 pts, 236 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The attachment was a signed-looking image in a 7z archive. The name hints that part of the image is outside the signed data.

## Solution

The C2PA `hash.data` assertion excludes an APP12 segment at offset 85425. Its `BLND` payload is a 160 by 340 one-bit bitmap. Two monochrome manifest thumbnails, after the first thumbnail’s C2PA crop and rotation, XOR with the bitmap to reveal `SEAL_TOKEN: K3Y_9F2A_7C4B`.

The vault assertion also gives a Rivest-Shamir-Wagner time-lock: square its base 715,000,000 times modulo a 2048-bit composite. The C/GMP loop below took about seven minutes. Hash the decimal result, a colon and the bare seal token. That key authenticates the AES-256-GCM ciphertext. The GCM tag is the useful final check here.

**Process**

1. Inspect the C2PA `hash.data` assertion in the JPEG rather than trusting the signed appearance. It excludes an APP12 segment beginning at byte 85425. That segment contains `BLND`, dimensions 160 by 340 and 6,800 packed bitmap bytes.
2. Extract the two monochrome manifest thumbnails. Apply the first thumbnail's declared crop and rotation, then XOR both thumbnails with the inverted `BLND` bitmap. The three shares reveal the exact seal token; the visible JPEG alone does not.
3. Read the vault assertion for `N`, `A`, `T`, nonce and ciphertext. Starting with `A`, perform 715,000,000 successive squarings modulo the 2048-bit `N`. The C/GMP loop implements this sequential step.
4. Hash the ASCII decimal final value, a literal colon and the bare seal token to obtain the AES-256 key. Decrypt with GCM and require its authentication tag to pass before using the plaintext.

Aligns the signed image layers and XORs their pixels to recover the seal token.

```python
"""Recover the seal token from three signed-provenance image layers."""

from pathlib import Path
from PIL import Image, ImageChops


ROOT = Path(__file__).resolve().parent
evidence = (ROOT / "extracted/out_of_scope/evidence.jpg").read_bytes()
assert evidence[85425:85429] == b"\xff\xec\x1a\x9a"
segment = evidence[85429:92237]
assert segment[:4] == b"BLND" and segment[4:8] == b"\x00\xa0\x01\x54"
assert len(segment[8:]) == 160 * 340 // 8

blind = Image.frombytes("1", (160, 340), segment[8:])
first = Image.open(ROOT / "embedded_303.png").convert("1")
first = first.crop((30, 70, 370, 230)).transpose(Image.Transpose.ROTATE_270)
second = Image.open(ROOT / "embedded_19513.png").convert("1")
assert first.size == second.size == blind.size

result = ImageChops.logical_xor(ImageChops.logical_xor(blind, first), second)
readable = result.transpose(Image.Transpose.ROTATE_90)
readable.resize((1360, 640), Image.Resampling.NEAREST).save(ROOT / "freshsol_seal.png")
print("Saved freshsol_seal.png; expected text: SEAL_TOKEN: K3Y_9F2A_7C4B")
```

Performs the required sequential modular squarings for the timelock.

```c
#include <gmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
int main(int argc,char**argv){
  // argv: nfile afile start target outfile
  mpz_t n,a,e; mpz_inits(n,a,e,NULL);
  FILE*f=fopen(argv[1],"r"); mpz_inp_str(n,f,10); fclose(f);
  f=fopen(argv[2],"r"); mpz_inp_str(a,f,10); fclose(f);
  long i=atol(argv[3]), target=atol(argv[4]); const char*out=argv[5];
  long chunk=5000000;
  mpz_ui_pow_ui(e,2,chunk); // 2^chunk
  struct timespec t0,t1; clock_gettime(CLOCK_MONOTONIC,&t0);
  while(i<target){
    long step = (target-i<chunk)?(target-i):chunk;
    if(step==chunk) mpz_powm(a,a,e,n);
    else { mpz_t e2; mpz_init(e2); mpz_ui_pow_ui(e2,2,step); mpz_powm(a,a,e2,n); mpz_clear(e2);} 
    i+=step;
    clock_gettime(CLOCK_MONOTONIC,&t1);
    double el=(t1.tv_sec-t0.tv_sec)+(t1.tv_nsec-t0.tv_nsec)/1e9;
    char tmp[512]; snprintf(tmp,sizeof tmp,"%s.tmp",out);
    FILE*g=fopen(tmp,"w"); gmp_fprintf(g,"{\"i\": %ld, \"a\": \"%Zd\"}\n",i,a); fclose(g);
    rename(tmp,out);
    fprintf(stderr,"%ld/%ld elapsed %.1fs\n",i,target,el); fflush(stderr);
  }
  gmp_printf("%Zd\n",a);
  return 0;
}
```

Derives the AES-GCM key from the timelock output and authenticates the vault plaintext.

```python
"""Authenticate the vault ciphertext with the completed timelock output."""

import argparse
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ROOT = Path(__file__).resolve().parent
SEAL_TOKEN = "K3Y_9F2A_7C4B"


def decode_cbor(data):
    def one(pos):
        first = data[pos]
        pos += 1
        major, extra = first >> 5, first & 31
        if extra < 24:
            value = extra
        else:
            width = {24: 1, 25: 2, 26: 4, 27: 8}[extra]
            value = int.from_bytes(data[pos : pos + width], "big")
            pos += width
        if major == 0:
            return value, pos
        if major == 1:
            return -1 - value, pos
        if major in (2, 3):
            raw = data[pos : pos + value]
            return (raw if major == 2 else raw.decode()), pos + value
        if major == 4:
            out = []
            for _ in range(value):
                item, pos = one(pos)
                out.append(item)
            return out, pos
        if major == 5:
            out = {}
            for _ in range(value):
                key, pos = one(pos)
                out[key], pos = one(pos)
            return out, pos
        if major == 7 and extra == 22:
            return None, pos
        raise ValueError((major, extra))

    result, end = one(0)
    assert end == len(data)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("xt_file", nargs="?", default="timelock_result.txt")
    args = parser.parse_args()
    vault_bytes = (ROOT / "vault.bin").read_bytes()
    evidence = (ROOT / "extracted/out_of_scope/evidence.jpg").read_bytes()
    assert evidence.find(vault_bytes) >= 0, "vault CBOR must occur in evidence.jpg"
    vault = decode_cbor(vault_bytes)
    assert vault["cipher"] == "aes-256-gcm"
    assert vault["hash"] == "sha256"
    assert vault["key_format"] == "decimal(x_T) + ':' + seal_token"
    xt = (ROOT / args.xt_file).read_text().strip()
    assert xt.isdecimal() and 0 <= int(xt) < int(vault["N"])
    key = hashlib.sha256((xt + ":" + SEAL_TOKEN).encode()).digest()
    ciphertext = bytes.fromhex(vault["ciphertext"])
    nonce = bytes.fromhex(vault["nonce"])
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    print("GCM tag verified. Plaintext:", plaintext.decode())


if __name__ == "__main__":
    main()
```

**Flag:** `flag{c2p4_k3str3l_bl1nd_sp0t_715m}`
