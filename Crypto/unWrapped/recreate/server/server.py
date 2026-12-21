#!/usr/bin/env python3
"""
unWrapped Server
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import struct
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

from crypto import kdf, mldsa, mlkem
from crypto.params import MLDSA_CHALLENGE, MLKEM_CHALLENGE

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("UNWRAPPED_DATA_DIR", BASE_DIR / "data"))
NONCE_TTL_SECONDS = int(os.environ.get("UNWRAPPED_NONCE_TTL", str(6 * 3600)))

_SEGMENT_RE = re.compile(r"^segment_\d{3}\.ts$")
_FREE_VIDEOS = {
    "wrapped_summary": {
        "id": "wrapped_summary",
        "title": "Wrapped 2026: My 2026 in Music",
        "duration_sec": 8,
        "tier": "free",
        "file": "wrapped_summary.mp4",
    },
    "listening_minutes": {
        "id": "listening_minutes",
        "title": "Wrapped 2026: Minutes Listened",
        "duration_sec": 8,
        "tier": "free",
        "file": "listening_minutes.mp4",
    },
}


class GetKeyRequest(BaseModel):
    nonce: str
    signature: dict[str, Any]


class WrappedState:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.stream_dir = data_dir / "stream"
        self.free_dir = data_dir / "free"

        self.premium_public = json.loads(
            (data_dir / "premium_acc_public.json").read_text(encoding="utf-8")
        )
        secrets = json.loads((data_dir / "server_secrets.json").read_text(encoding="utf-8"))

        self.dsa_pk: dict = self.premium_public["dsa_pk"]
        self.kem_pk: dict = self.premium_public["kem_pk"]
        self.k_master: bytes = bytes.fromhex(secrets["k_master"])
        self.nonce_hmac_key: bytes = bytes.fromhex(secrets["nonce_hmac_key"])
        self.num_segments: int = int(secrets["num_segments"])
        self.segment_keys: list[bytes] = kdf.derive_all_segment_keys(self.k_master, self.num_segments)

        self._used_nonces: dict[str, int] = {}
        self._lock = threading.Lock()

    def issue_nonce(self) -> str:
        ts_bytes = struct.pack(">Q", int(time.time()))
        rnd_bytes = os.urandom(16)
        mac = hmac.new(self.nonce_hmac_key, ts_bytes + rnd_bytes, hashlib.sha256).digest()[:16]
        return (ts_bytes + rnd_bytes + mac).hex()

    def verify_and_consume_nonce(self, nonce_hex: str) -> None:
        if len(nonce_hex) != 80 or nonce_hex != nonce_hex.lower():
            raise HTTPException(status_code=400, detail="Invalid nonce format")
        try:
            raw = bytes.fromhex(nonce_hex)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid hex in nonce") from exc

        ts_bytes, rnd_bytes, mac = raw[:8], raw[8:24], raw[24:40]
        expected_mac = hmac.new(
            self.nonce_hmac_key, ts_bytes + rnd_bytes, hashlib.sha256
        ).digest()[:16]
        if not hmac.compare_digest(mac, expected_mac):
            raise HTTPException(status_code=401, detail="Invalid nonce MAC")

        now = int(time.time())
        ts = struct.unpack(">Q", ts_bytes)[0]
        if ts > now + 30 or (now - ts) > NONCE_TTL_SECONDS:
            raise HTTPException(status_code=401, detail="Nonce expired")

        with self._lock:
            cutoff = now - NONCE_TTL_SECONDS
            self._used_nonces = {k: v for k, v in self._used_nonces.items() if v >= cutoff}
            if nonce_hex in self._used_nonces:
                raise HTTPException(status_code=401, detail="Nonce already used")
            self._used_nonces[nonce_hex] = now


def create_app(data_dir: Path = DATA_DIR) -> FastAPI:
    state = WrappedState(data_dir)
    app = FastAPI(title="Wrapped 2026 Streaming API")

    @app.get("/")
    def index() -> dict[str, Any]:
        return {
            "service": "Wrapped 2026",
            "edition": "unWrapped",
            "endpoints": {
                "feed": "/api/wrapped/feed",
                "stats": "/api/wrapped/stats",
                "premium_profile": "/api/wrapped/premium-profile",
                "nonce": "/api/nonce",
                "get_key": "/api/get-key",
            },
        }

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/wrapped/feed")
    def wrapped_feed() -> dict[str, Any]:
        items = [
            {
                "id": v["id"],
                "title": v["title"],
                "duration_sec": v["duration_sec"],
                "tier": "free",
                "stream_url": f"/api/stream/free/{v['id']}",
            }
            for v in _FREE_VIDEOS.values()
        ]
        items.append(
            {
                "id": "",
                "title": "",
                "tier": "premium",
                "drm": "PQC-HLS-AES128",
                "manifest_url": "/api/stream/premium/playlist.m3u8",
                "key_exchange_url": "/api/get-key",
            }
        )
        return {"year": 2026, "stories": items}

    @app.get("/api/wrapped/stats")
    def wrapped_stats() -> dict[str, Any]:
        return {
            "year": 2026,
            "top_genres": ["Dream Pop", "Synthwave", "Post-Quantum Lo-Fi", "Ambient"],
            "global_minutes_streamed": 482910442,
            "premium_tier_cutoff": "Top 0.001%",
        }

    @app.get("/api/stream/free/{video_id}")
    def get_free_video(video_id: str) -> FileResponse:
        meta = _FREE_VIDEOS.get(video_id)
        if not meta:
            raise HTTPException(status_code=404, detail="Video not found")
        path = state.free_dir / meta["file"]
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Free clip unavailable")
        return FileResponse(path, media_type="video/mp4", filename=meta["file"])

    @app.get("/api/wrapped/premium-profile")
    def get_premium_profile() -> dict[str, Any]:
        return state.premium_public

    @app.get("/api/stream/premium/playlist.m3u8")
    def get_premium_playlist() -> PlainTextResponse:
        playlist_path = state.stream_dir / "playlist.m3u8"
        if not playlist_path.is_file():
            raise HTTPException(status_code=404, detail="Manifest not found")
        return PlainTextResponse(
            playlist_path.read_text(encoding="utf-8"),
            media_type="application/vnd.apple.mpegurl",
        )

    @app.get("/api/stream/premium/{segment_name}")
    def get_premium_segment(segment_name: str) -> FileResponse:
        if not _SEGMENT_RE.match(segment_name):
            raise HTTPException(status_code=400, detail="Invalid segment filename")
        seg_path = state.stream_dir / segment_name
        if not seg_path.is_file():
            raise HTTPException(status_code=404, detail="Segment not found")
        return FileResponse(seg_path, media_type="video/mp2t", filename=segment_name)

    @app.get("/api/nonce")
    def get_nonce() -> dict[str, Any]:
        return {
            "nonce": state.issue_nonce(),
            "expires_in": NONCE_TTL_SECONDS,
        }

    @app.post("/api/get-key")
    def post_get_key(req: GetKeyRequest) -> dict[str, Any]:
        state.verify_and_consume_nonce(req.nonce)

        try:
            valid = mldsa.verify(
                state.dsa_pk,
                req.nonce.encode("utf-8"),
                req.signature,
                MLDSA_CHALLENGE,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Malformed signature: {exc}") from exc

        if not valid:
            raise HTTPException(status_code=403, detail="Premium pass verification failed")

        kem_ct, shared_secret = mlkem.encaps(state.kem_pk, os.urandom(32), MLKEM_CHALLENGE)
        wrapped_keys, gcm_tag = kdf.wrap_segment_keys(
            segment_keys=state.segment_keys,
            shared_secret=shared_secret,
            kem_pk=state.kem_pk,
            nonce_hex=req.nonce,
            kem_ct=kem_ct,
            params=MLKEM_CHALLENGE,
        )

        return {
            "nonce": req.nonce,
            "kem_ciphertext": kem_ct,
            "wrapped_keys": wrapped_keys.hex(),
            "gcm_tag": gcm_tag.hex(),
            "num_segments": state.num_segments,
        }

    return app


app = create_app() if (DATA_DIR / "premium_acc_public.json").is_file() else None
