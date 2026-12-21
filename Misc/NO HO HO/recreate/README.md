# NO HO HO — local recreation

> **Two implementations in this folder.** `server/chall.py` (+ `serve.sh`, `solve/solve.py`, this README) is the side-channel version rebuilt from the live service: WiFi-CSI/power PIN recovery, scrypt escrow, verbatim virtual filesystem. `server/server.py` is an alternate simpler "PIN hidden in system files" rebuild. Both are runnable; this README documents the side-channel one.


Original endpoint: `nc 136.71.32.116 6005`. The handout had **no files** — this is a
pure black-box terminal. This recreation rebuilds the service from the live
protocol so you can practise the side-channel PIN recovery offline.

> **Flag is a placeholder.** Set the real value in `server/flag.txt`.

## What is modelled

The original terminal exposes a virtual Linux filesystem (`ls/cd/pwd/cat/head/
tail/stat/xxd/base64/clear/exit`), a `simulate_user` command that generates a
user's keypad interaction, and `unlock <PIN>` with a **3-attempt lockout** whose
action is `rotate_session_pin_and_reset_fs`. The virtual filesystem in
`server/fs_capture.json` is captured verbatim from the live service.

The puzzle is a **multi-sensor side channel**: the 6-digit PIN is a sequence of
keypad presses, and each press perturbs several "diagnostics":

| File | Signal | Digit leaks via |
|---|---|---|
| `/var/log/vendor/phy_ring0` | WiFi CSI (802.11ac) | 3 RX antennas see a phase/magnitude shift proportional to the touch coordinate; trilaterate the key |
| `/var/log/hwmon/rail_samp0` | PMIC current trace | one current plateau per press, level ∝ digit |
| `/var/log/vendor/mems_fifo` | IMU `<Q6f>` records | accelerometer impulse ∝ digit |
| `/var/spool/mqtt/pub_queue` | MQTT telemetry | `digest_sha256` of the PIN |
| `/var/log/security/se_escrow` | scrypt-encrypted escrow | decrypt with the recovered PIN to get the flag |

The tooling files (`system/ui/input_map`, `board/rev2_cal`, `board/enclosure_map`,
`hwmon/pmic_shunt`, `brcm/nvram_cal`) supply the pixel→mm scale, panel offset,
antenna positions and ADC calibration needed to convert raw traces into digits.

Because the original did not publish its exact encoding, this recreation uses a
**self-consistent** model with the same structure and the same solving skill
(position/current inference → PIN → unlock or escrow decrypt). The complete
original file contents and calibration numbers are preserved.

## Run

```sh
chmod +x serve.sh server/run.sh
./serve.sh            # listens on 127.0.0.1:6005
# or Docker:
docker build -t nohoho server && docker run -p 6005:6005 nohoho
```

Then solve:

```sh
python3 solve/solve.py 127.0.0.1 6005
```

The solver recovers the PIN two independent ways (CSI trilateration and the
power trace), cross-checks them, and unlocks. Three wrong attempts rotate the
PIN and regenerate every trace — just like the original.

## Files

- `server/chall.py` — the terminal service (stdlib only).
- `server/fs_capture.json` — verbatim virtual filesystem from the live service.
- `server/flag.txt` — placeholder flag.
- `solve/solve.py` — end-to-end solver.
