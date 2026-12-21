#!/usr/bin/env python3
"""Generate the runtime data directory for the unWrapped recreation.

The handout only ships the *public* profile (`premium_acc_public.json`) and the
crypto package -- the server-side secrets and the encrypted HLS segments were
never published. This script synthesises them so the service runs end-to-end:

  data/premium_acc_public.json   copy of the handout profile (the DSA/KEM public keys)
  data/server_secrets.json       k_master (16 bytes), nonce_hmac_key (32 bytes), num_segments
  data/stream/playlist.m3u8      manifest listing segment_000..002.ts
  data/stream/segment_00N.ts     AES-128-CBC (PKCS#7) MPEG-TS packets; the flag is
                                 embedded in the payload of a late packet
  data/free/*.mp4                tiny placeholder clips for the free tier

Segment encryption matches `crypto/kdf.py`:
    key_i = HMAC-SHA3-256(k_master, b"HLS-AES128-SEG-" || uint32_be(i))[:16]
    iv_i  = uint128_be(i + 1)
    ct    = AES-CBC(key_i, iv_i, PKCS7(plaintext))

Usage:  python3 make_data.py [--flag 'flag{...}'] [--force]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER = HERE / "server"
DATA = SERVER / "data"
sys.path.insert(0, str(SERVER))

from crypto import kdf  # noqa: E402

DEFAULT_FLAG = "flag{unwr4pp3d_l0c4l_pl4c3h0ld3r}"
K_MASTER = bytes.fromhex("00112233445566778899aabbccddeeff")
NONCE_KEY = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0" * 2)
NUM_SEGMENTS = 3
TS_PACKET = 188


def ts_packet(pid: int, payload: bytes, cc: int) -> bytes:
    """Minimal 188-byte MPEG-TS packet with sync byte 0x47."""
    header = bytes([
        0x47,
        0x40 | ((pid >> 8) & 0x1F),   # PUSI=1
        pid & 0xFF,
        0x10 | (cc & 0x0F),           # payload only
    ])
    body = payload[: TS_PACKET - 4]
    return header + body + b"\xff" * (TS_PACKET - 4 - len(body))


def build_segment(index: int, flag: str) -> bytes:
    """A few dozen TS packets; the flag text sits in the payload of late packets."""
    packets = []
    total = 24 + index * 6
    for i in range(total):
        text = f"UNWRAPPED segment={index:03d} packet={i:03d} ".encode()
        if index == NUM_SEGMENTS - 1 and i >= total - 4:
            text = f"FRAME {i:03d} ".encode() + flag.encode()
        packets.append(ts_packet(0x100 + index, text, i))
    return b"".join(packets)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flag", default=os.environ.get("FLAG", DEFAULT_FLAG))
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    if DATA.exists() and not args.force:
        print(f"{DATA} already exists (use --force to regenerate)")
        return 0

    (DATA / "stream").mkdir(parents=True, exist_ok=True)
    (DATA / "free").mkdir(parents=True, exist_ok=True)

    profile = SERVER / "premium_acc_public.json"
    (DATA / "premium_acc_public.json").write_text(profile.read_text(encoding="utf-8"), encoding="utf-8")

    (DATA / "server_secrets.json").write_text(json.dumps({
        "k_master": K_MASTER.hex(),
        "nonce_hmac_key": NONCE_KEY.hex(),
        "num_segments": NUM_SEGMENTS,
        "flag": args.flag,
    }, indent=2) + "\n", encoding="utf-8")

    keys = kdf.derive_all_segment_keys(K_MASTER, NUM_SEGMENTS)
    playlist = ["#EXTM3U", "#EXT-X-VERSION:3", "#EXT-X-TARGETDURATION:8", "#EXT-X-MEDIA-SEQUENCE:0"]
    for i, key in enumerate(keys):
        plain = build_segment(i, args.flag)
        ct = kdf.encrypt_segment(plain, key, kdf.derive_segment_iv(i))
        name = f"segment_{i:03d}.ts"
        (DATA / "stream" / name).write_bytes(ct)
        playlist.append("#EXTINF:8.0,")
        playlist.append(name)
        # sanity: decryption round-trips and TS sync is intact
        assert kdf.decrypt_segment(ct, key, kdf.derive_segment_iv(i)) == plain
        assert plain[0] == 0x47 and plain[TS_PACKET] == 0x47
    playlist.append("#EXT-X-ENDLIST")
    (DATA / "stream" / "playlist.m3u8").write_text("\n".join(playlist) + "\n", encoding="utf-8")

    for clip in ("wrapped_summary.mp4", "listening_minutes.mp4"):
        (DATA / "free" / clip).write_bytes(
            b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + b"\x00" * 1024
        )

    print(f"wrote {DATA} (flag={args.flag})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
