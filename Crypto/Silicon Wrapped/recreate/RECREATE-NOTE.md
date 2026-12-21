# Recreation note — Silicon Wrapped

**Original endpoint:** `nc 136.71.32.116 6006`

**Status:** recreated. See [`README.md`](README.md) for setup and `server/`
for the runnable oracle + `solve/` for the DFA solver.

No server source shipped with the challenge (only Verilog for the demo PUF and
a test vector), so this is a faithful black-box rebuild of the documented
protocol. It uses the genuine Ascon-AEAD128 algorithm (vendored reference
implementation) and a real wrapped flag under a local key; the dual-deck DMR
fault oracle and PROBE trace are simulated in Python so the DFA solve is
tractable without Verilator. The real key/flag were server-side; both are
placeholders here (set `KEY` / `FLAG`). End-to-end key recovery and decryption
were verified.

See the challenge description at `../description.md` for the original text.
