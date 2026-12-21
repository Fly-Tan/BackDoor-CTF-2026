# Your Year in Fraud / GhostNeuron — local recreation

> **Two implementations in this folder.** `server/server.py` (+ `server/setup.sh`, `solve/submit.py`, this README) is the real `ezkl verify` oracle using the genuine binary + full circuit. `server/chall.py` (+ `serve.sh`, `solve/solve.py`) is a self-contained model-mode verifier (no 124 MB handout needed) that enforces the same three checks. Both are runnable.


Faithful local instance of the `nc 136.71.32.116 6001` proof oracle. The
**genuine custom `ezkl` binary and the full circuit** (proving key, verifying
key, SRS, compiled network, settings, input sample) are taken directly from the
shipped handout zip — no crypto is stubbed. Only the real flag string (which was
server-side) is replaced with a placeholder.

## Setup

```sh
cd server
./setup.sh                 # extracts ezkl + circuit/ from ../../files/ghostneuron_public.zip
                           # (requires git-lfs pull if the zip is still an LFS pointer)
```

`setup.sh` is idempotent and extracts ~180 MB into `server/circuit/` (gitignored).

## Run

Quick start — model-mode verifier, no setup needed (same protocol, same three checks):

```sh
./serve.sh                 # nc 127.0.0.1 6001
python3 solve/solve.py 127.0.0.1 6001
```

Real `ezkl` mode (after `./setup.sh`, i.e. `cd server && ./setup.sh`):

```sh
cd server
python3 server.py                                   # 127.0.0.1:6001
FLAG='flag{my_test_flag}' PORT=6001 python3 server.py
HOST=0.0.0.0 python3 server.py                      # expose on all interfaces
```

Or behind socat, like the original TCP service:

```sh
socat -T600 TCP-LISTEN:6001,reuseaddr,fork EXEC:"python3 -u server.py"
```

## Protocol (identical to the handout README)

1. Server prints a banner containing a random hex **challenge**.
2. Proof of work: find `N` such that `SHA256(challenge + N)` has 20 leading zero bits.
3. Send `<challenge>:<N>:<proof.json>` then `END_PROOF` on its own line (or EOF).
4. The oracle runs `ezkl verify`, checks the committed public inputs equal `input.json`,
   checks the committed output is above the fraud threshold (`> 0`), and prints the flag.

## Testing

Generate the benign proof (sanity check — should be rejected at the threshold):

```sh
cd server/circuit
./ezkl gen-witness -D input.json -M network.ezkl -O witness.json -V vk.json -P srs
./ezkl prove -W witness.json -M network.ezkl --pk-path pk.key --proof-path proof.json --srs-path srs
cd ../solve && python3 submit.py ../server/circuit/proof.json
# -> [-] rejected: output -3.472168 is not above the fraud threshold
```

The actual challenge is to produce a proof that verifies, keeps the 64 public
inputs identical to the sample, and commits an output above 0 — the automated
"debloating" pass removed a range check, so an out-of-range field element can be
smuggled through `ezkl verify`. See `../recreate/../description.md` and the
handout `README.md` for the field modulus and output scale (2^13).

## Notes

- The oracle reads the output from the cryptographically-bound `instances` field
  (little-endian BN254 field elements, signed fixed-point / 8192), not from the
  editable `pretty_public_inputs` metadata.
- Rate limiting matches the original: 10 attempts per IP per 5 minutes.
- Flags are placeholders; set `FLAG` to your own value.
