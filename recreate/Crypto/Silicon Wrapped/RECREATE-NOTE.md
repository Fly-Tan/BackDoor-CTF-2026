# Recreation note — Silicon Wrapped

**Original endpoint:** `nc 136.71.32.116 6006`

**Status:** not auto-recreated — the handout contained no runnable server code or binary.

Handout is Verilog (ro_puf_demo.v, top_soc.v, test_vector.json) — an FPGA PUF/Ascon fault challenge. Recreate in simulation with Verilator: compile top_soc.v, drive the DMR glitch comparison, and expose the placeholder flag over a local socat service on the same protocol. Original endpoint: nc 136.71.32.116 6006

See the challenge description at `../../Crypto/Silicon Wrapped/description.md` for the original text and any downloadable files.
