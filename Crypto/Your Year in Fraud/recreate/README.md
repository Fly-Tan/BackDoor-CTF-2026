# Your Year in Fraud — local recreation

Original endpoint: `nc 136.71.32.116 6001`. The handout is a ~124 MB EZKL zkML
circuit plus a custom `ezkl` binary; there is no server source. This recreation
reproduces the observed oracle protocol and its three checks so you can develop
a client/solve locally.

> **Flag is a placeholder.** Set the real value in `server/flag.txt`.

## The challenge

A fraud-detection ML circuit classified a sample transaction as **BENIGN**
(honest output ≈ −3.47). An automated "debloating" pass removed one range
check. The soundness gap lets you build a witness for the **same public input**
whose output field element wraps modulo the BN254 scalar field and decodes to a
score above the **21.3** fraud threshold, producing a proof that still verifies
against `vk.json`.

The oracle:

1. prints a banner stating the honest output is BENIGN and the target is >21.3;
2. reads `proof.json` until a line `END_PROOF` (or EOF);
3. runs `ezkl verify`, checks the committed input matches the sample, checks the
   committed output exceeds the threshold;
4. prints the flag only when all three hold.

The exact live banner and failure messages were captured from the running
service and reproduced verbatim.

## Two modes

- **`model`** (default, no download needed): a self-contained symbolic verifier
  that enforces the same three checks on a JSON proof envelope. Lets you test
  the full client/protocol loop offline without the 124 MB artifact.
- **`real`**: shells out to the real `ezkl verify` using the shipped circuit.
  Run `./setup.sh` first to fetch the handout (Hugging Face), place `circuit/`
  and the `ezkl` binary in `server/`, then start with `MODE=real`.

## Run

```sh
chmod +x serve.sh setup.sh
./serve.sh            # 127.0.0.1:6001, model mode
MODE=real ./serve.sh  # after ./setup.sh
# Docker (model mode):
docker build -t yif server && docker run -p 6001:6001 yif
```

Solve (model mode):

```sh
python3 solve/solve.py 127.0.0.1 6001
```

For the real circuit solve: generate a witness with `ezkl gen-witness`, tamper
the output field element so it wraps mod `p` into a value > 21.3 × 2^13 while
keeping the input fixed, run `ezkl prove` with the shipped `pk.key`, and submit
the resulting `proof.json`. The removed range check is what makes this witness
satisfy the remaining constraints.

## Files

- `server/chall.py` — oracle with model + real verification modes.
- `server/Dockerfile`, `serve.sh`, `setup.sh` — launch/fetch helpers.
- `solve/solve.py` — model-mode client; documents the real solve path.
