# unWrapped — local recreation

Full Python HTTP service copied from the handout: `server.py`, `crypto/` (kdf, mldsa, mlkem, ntt, params), `premium_acc_public.json`, `requirements.txt`.

Original endpoint: http://136.71.32.116:6010/ (offline).

## Run

```sh
./run.sh                 # http://127.0.0.1:6010  (PORT=6010 ./run.sh 16010 to move it)
```

`run.sh` calls `make_data.py` on first run, then serves `server:app` with uvicorn on
`UNWRAPPED_DATA_DIR=server/data`. The handout shipped only the **public** profile
(`premium_acc_public.json`) and the crypto package; the server-side secrets and the
encrypted HLS segments were never published, so `make_data.py` synthesises them:

| File | What it is |
|---|---|
| `server/data/premium_acc_public.json` | copy of the handout profile (ML-DSA / ML-KEM public keys) |
| `server/data/server_secrets.json` | `k_master` (16 B), `nonce_hmac_key` (32 B), `num_segments=3`, placeholder `flag` |
| `server/data/stream/playlist.m3u8` | manifest listing the three segments |
| `server/data/stream/segment_00N.ts` | AES-128-CBC (PKCS#7) MPEG-TS, 188-byte packets; the flag text sits in a late packet of the last segment |
| `server/data/free/*.mp4` | tiny placeholder clips for the free tier |

Regenerate with a different flag:

```sh
python3 make_data.py --flag 'flag{my_local_flag}' --force
```

Segment keys follow the handout KDF (`crypto/kdf.py`):

```
K_seg_i = HMAC-SHA3-256(K_master, "HLS-AES128-SEG-" || uint32_be(i))[:16]
IV_i    = uint128_be(i + 1)
```

so the writeup's last step (unwrap the KEM response, `decrypt_segment` each `.ts`,
look for the flag in the late frames) works verbatim against this instance.

## Endpoints

`GET /` · `/health` · `/api/wrapped/feed` · `/api/wrapped/stats` ·
`/api/wrapped/premium-profile` · `/api/nonce` · `/api/stream/free/{id}` ·
`/api/stream/premium/playlist.m3u8` · `/api/stream/premium/segment_00N.ts` ·
`POST /api/get-key`

## Goal

"Creator-exclusive bonus stream ... tucked inside public recap drops / platform stats / cached profile snapshot." The public profile leaks the verification key, the custom ML-DSA verifier only checks the low 18 bits of each packed 21-bit `z` slot, and a forged signature buys wrapped segment keys. See [`../writeup/writeup.md`](../writeup/writeup.md).
