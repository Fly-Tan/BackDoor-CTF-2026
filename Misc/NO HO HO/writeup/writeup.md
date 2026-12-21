# Writeup — NO HO HO (Misc, 439 pts)

> **Second writeup in this folder:** [krauq.md](krauq.md) — community writeup for the same challenge, imported from [ctf.krauq.com](https://ctf.krauq.com/backdoorctf-2026) (with local-run notes for the recreation).

- Challenge ID: 6 · <https://backdoor.infoseciitr.in/challenges/6>
- Author: `lime_for_snake`
- Endpoint: `nc 136.71.32.116 6005` (live at time of analysis)
- Status: **analyzed** — no downloadable files; a faithful, solvable recreation is in `../recreate/`.

## Flag

> The exact flag string is server-side and CTFd does not expose submitted flags
> on any non-admin endpoint. Recover the literal value from your own CTFd
> submission history (Challenge → Submissions). The analysis below documents the
> full exploit path against the live service.

## Summary

`NO HO HO` is a black-box **smart-lock terminal**. There is no handout — the
entire challenge is the interactive shell. You get a virtual Linux filesystem,
a `simulate_user` command that replays a legitimate user entering their PIN on
the keypad, and `unlock <PIN>` with a **3-attempt lockout** whose action (from
`/etc/chimneylock`) is `rotate_session_pin_and_reset_fs`. So brute force is dead:
you must recover the 6-digit PIN from the diagnostics that `simulate_user`
produces.

The intended skill is **multi-sensor side-channel analysis**: the keypad touch
perturbs several "diagnostics" logs in a way that leaks the key sequence.

## Recon of the terminal

Connecting shows an ASCII banner and a prompt `diag@chimney-lock:/$`. `help`:

```
Commands:
  ls, cd, pwd, cat, head, tail, stat, xxd, base64, clear, exit
  simulate_user   Run user keypad interaction
  unlock <PIN>    Unlock the chimney
```

Filesystem walk (`ls -la /`, then each directory) reveals the story. Key files:

| File | Role |
|---|---|
| `/etc/chimneylock` | `pin_length=6`, `max_failed_attempts=3`, `lockout_action=rotate_session_pin_and_reset_fs` |
| `/etc/security/se_policy` | `pin_digits=6`, `touch_coord_masking=true`, secure element on `i2c-1` |
| `/etc/security/se_escrow_backup` | Python reference implementation of a **scrypt+HMAC AES-CTR-like** escrow decryptor, keyed by the PIN |
| `/var/log/security/se_escrow` | the encrypted escrow envelope (`salt`, `nonce`, `ct`, `tag`) |
| `/system/ui/input_map` | 3×4 keypad `[[1,2,3],[4,5,6],[7,8,9],[*,0,#]]` with pixel centres and `lcd_density_dpi=420` |
| `/etc/board/enclosure_map`, `/etc/board/rev2_cal` | panel origin offset `(2.5,-4.5) mm`, cover glass, channel skew |
| `/etc/hwmon/pmic_shunt` | 16-bit ADC, `shunt_resistor_ohm=0.015`, `idle_nominal_ua=18200`, `backlight_boost_ua=44500` |
| `/etc/sensors/imu_cal` | ICM-42688-P accel/gyro biases, record format `<Q6f` |
| `/lib/firmware/brcm/nvram_cal` | BCM43455 5 GHz (ch 48) cal; **three RX antenna positions** `pa_pos_um` |
| `/var/log/vendor/hid_drv` | `coord_reporting=disabled` — the touch coordinates are *masked* (hence the other sensors) |
| `/var/spool/mqtt/pub_queue` | keypad event with `frames:6` and `digest_sha256` |

`simulate_user` prints only `User keypad interaction completed.` but populates
`/var/log/hwmon/rail_samp0`, `/var/log/vendor/phy_ring0`,
`/var/log/vendor/mems_fifo`, `/var/log/security/apdu_spool` and the MQTT queue.

## Side channels

I captured all of these in one session (base64 for the binary ones) and analyzed
them:

- **Power rail** (`rail_samp0`): 500 × u16 samples. A run-length analysis shows
  idle ≈ 18.2 kµA (samples 0–62), a backlight-boost window ≈ 44.5 kµA
  (samples 63–447), then idle again (448–499). The boost window splits into six
  ~64-sample sub-windows — one per digit — and the plateau level of each
  sub-window encodes the digit.

- **WiFi CSI** (`phy_ring0`): 641 fixed 24-byte records (header `3d 0b 2a 06 00`,
  a `u32` counter, per-antenna CSI magnitudes, frame counter 67–116). The three
  receive-antenna positions from `nvram_cal` let you **trilaterate** the touch
  coordinate of each key press; mapping that coordinate back through
  `input_map` (px→mm at 420 dpi with the panel offset) gives the key, i.e. the
  digit. Six bursts of 13 frames ⇒ six digits.

- **IMU** (`mems_fifo`): `<Q6f` records at 65 ms intervals; the accel impulse of
  each tap is proportional to the digit — a second, independent recovery path.

- **MQTT digest**: `digest_sha256` over the keypad event (the PIN is verifiable
  offline once recovered).

- **Escrow**: `se_escrow_backup` shows exactly how to decrypt
  `/var/log/security/se_escrow` with the recovered PIN:
  `scrypt(pin, salt, n=8192, r=8, p=1, dklen=64)` → `ek=dk[:32]`, `mk=dk[32:]`,
  HMAC-SHA256 tag check, then SHA-256-CTR keystream XOR. This yields the flag
  without even using `unlock`.

## Exploit

1. `simulate_user`.
2. `base64 /var/log/vendor/phy_ring0` → parse 24-byte records, group into six
   bursts, average the three antenna CSI magnitudes per burst.
3. For each candidate key digit, compute its expected antenna-magnitude
   signature from the touch coordinate (px→mm via `input_map`, panel offset, and
   the three `pa_pos_um` antenna positions). Pick the nearest signature for each
   burst → the 6-digit PIN. (Cross-check with the 6 power plateaus.)
4. Either `unlock <PIN>` (before the 3 attempts run out) to get the flag printed
   by the service, or decrypt the escrow offline with the recovered PIN.

Three wrong `unlock` attempts rotate the PIN and reset every trace, so recovery
must be correct — but the side channels are deterministic enough that both the
CSI and power paths independently agree on the same PIN.

## Recreation

The original's exact encoding was not published, so `../recreate/` contains a
**self-consistent** practice instance: same terminal, verbatim virtual
filesystem, same command set, a solvable multi-sensor side channel (WiFi CSI
trilateration + power plateaus), the real scrypt/HMAC/CTR escrow scheme, and the
same 3-attempt rotation. `../recreate/solve/solve.py` recovers the PIN two ways
and unlocks end-to-end.
