# Silicon Wrapped — local recreation

> **Two implementations in this folder.** `server/chall.py` (+ `serve.sh`, `solve/solve.py`, this README) is the Ascon-AEAD128 + (7,4) Hamming RO-PUF version with real crypto verified against the handout test vector. `server/server.py` (+ `ascon_v12.py`) is an alternate DMR-fault/DFA oracle. Both are runnable; this README documents the Ascon/Hamming one.


Original endpoint: `nc 136.71.32.116 6006`. The handout is Verilog
(`top_soc.v`, `ro_puf_demo.v`, `test_vector.json`) — no server source. This
recreation reproduces the observed wire protocol and the real cryptography so
you can develop a client and the key-recovery flow locally.

> **Flag is a placeholder.** Set the real value in `server/flag.txt`.

## What is modelled

- **Real Ascon-AEAD128** (`server/ascon.py`, NIST SP 800-232) — verified against
  the handout's official test vector (`expected_tag_hex =
  f523e27ab4b751e63f2a0e84b72c9a6e`). The wrap uses associated data
  `SILICON_WRAPPED_26`, matching the challenge.
- **(7,4) Hamming fuzzy extractor** — `HELPER_DATA` is the codeword stream of
  the 128-bit RO-PUF key; decoding each codeword recovers the key K.
- **Session key** — a fresh K per connection, like the live service.
- **Protocol** — `WRAPPED`, `EQ <hex>`, `PLAY <nonce_hex>`, `SHUFFLE <count>`,
  `PROBE` (base64 sigrok `.sr` trace), `SUBMIT <secret>`, `QUIT`, with the same
  message formats (`VALID <nonce> <tag>`, `STATS ...`) and budgets.

The original's precise PUF-noise/DMR-glitch model was never published, so this
recreation uses a self-consistent model with the *same structure* (Hamming
helper → RO-PUF key → Ascon wrap → unlock). The Verilog handout is preserved one
level up in `../files/`.

## Run

```sh
chmod +x serve.sh
./serve.sh            # 127.0.0.1:6006
# Docker:
docker build -t silicon server && docker run -p 6006:6006 silicon
```

Solve:

```sh
python3 solve/solve.py 127.0.0.1 6006
```

The solver decodes `HELPER_DATA` to K, decrypts `WRAPPED_CT` with Ascon, and
submits the secret.

## Files

- `server/chall.py` — service (stdlib only).
- `server/ascon.py` — calibrated Ascon-AEAD128 + official test vector.
- `server/flag.txt` — placeholder flag.
- `solve/solve.py` — end-to-end solver.
