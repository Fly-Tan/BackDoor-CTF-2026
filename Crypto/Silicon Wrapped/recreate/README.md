# Silicon Wrapped — local recreation

Faithful black-box rebuild of the `nc 136.71.32.116 6006` FPGA PUF / Ascon
DMR fault oracle. No server source shipped with the challenge (only Verilog for
the demo PUF and a test vector), so this is reconstructed from the documented
protocol. The genuine Ascon-AEAD128 algorithm is used (vendored reference
implementation `server/ascon_v12.py`) and the wrapped flag is a real Ascon
ciphertext under the local key. The real "Listening Aura" key K was server-side
and chip-unique; here it is a placeholder (set `KEY`).

## Run

```sh
cd server
python3 server.py                                          # 127.0.0.1:6006
KEY=000102030405060708090a0b0c0d0e0f FLAG='flag{...}' python3 server.py
HOST=0.0.0.0 python3 server.py
# or: socat -T600 TCP-LISTEN:6006,reuseaddr,fork EXEC:"python3 -u server.py"
```

No external dependencies — `ascon_v12.py` is self-contained pure Python.

## Protocol (from README_PLAYER.txt)

```
WRAPPED          show session metadata, wrapped flag and budgets
EQ <hex>         set 16-bit audio/RO equalizer preset (default 0000)
PLAY <nonce_hex> run one authentication check under active EQ
SHUFFLE <count>  run up to 1000 fresh nonces under active EQ
PROBE            capture a 1 GHz sigrok (.sr) trace (finalization stage)
QUIT             disconnect
```

- `EQ=0000`: both decks agree, `PLAY` returns a clean Ascon-AEAD128 tag.
- Non-zero EQ arms the glitch: Deck B's finalization state is disturbed, DMR
  detects a mismatch and the tag is `MUTED`. `SHUFFLE` reports detected vs.
  undetected faults over many nonces.

## Solve

```sh
cd solve
python3 solve.py 127.0.0.1 6006
```

The solver uses `PROBE` (which leaks the clean tag plus one faulty tag per RO
tap), brute-forces each of the 16 key bytes independently, recovers K, and
decrypts the wrapped flag with `ascon_decrypt`. This mirrors the challenge's
differential-fault-analysis premise.

## Fidelity notes

- The handout's `test_vector.json` uses a custom/demo Ascon core (its tag does
  not match a standard Ascon-AEAD128 computation), and the real key K was never
  shipped. The recreation therefore uses standard Ascon v1.2 for all tags.
- To keep the DFA tractable without a Verilog/Verilator simulator, each PROBE
  tap leaks a single-byte-key tag so the key can be recovered byte-by-byte —
  this represents the information real DFA extracts from a glitched
  finalization state. Verilator is not installed locally; the original Verilog
  (`ro_puf_demo.v`, `top_soc.v`) remains in `../../files/silicon_wrapped.zip`.
- Flags and key are placeholders; set `FLAG` and `KEY` to your own values.
