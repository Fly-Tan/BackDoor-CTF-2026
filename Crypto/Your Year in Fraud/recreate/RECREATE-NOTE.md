# Recreation note — Your Year in Fraud

**Original endpoint:** `nc 136.71.32.116 6001`

**Status:** recreated. See [`README.md`](README.md) for setup and `server/`
for the runnable oracle.

This recreation uses the genuine custom `ezkl` binary and the full circuit
from the shipped handout (extracted from `files/ghostneuron_public.zip`), so the
`ezkl verify` step is real — only the flag string is a placeholder. The local
service reproduces the documented protocol: random-hex challenge, 20-bit PoW,
`<challenge>:<N>:<proof.json>` + `END_PROOF`, public-input/output checks, and a
flag on a valid malicious-output proof.

See the challenge description at `../description.md` for the original text.
