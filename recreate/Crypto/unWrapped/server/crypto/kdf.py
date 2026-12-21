from __future__ import annotations

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .ntt import ntt
from .params import MLKEMParams, MLKEM_CHALLENGE


SEG_KEY_PREFIX = b"HLS-AES128-SEG-"
SALT_DOMAIN = b"PQC-STREAM-SALT-v1"
KEK_LABEL = b"PQC-STREAM-KEK-v1"
IV_LABEL = b"PQC-STREAM-IV-v1"


def _hmac_sha3_256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha3_256).digest()


def byte_encode(poly: list[int], d: int) -> bytes:
    mask = (1 << d) - 1
    acc = 0
    for i, c in enumerate(poly):
        acc |= (c & mask) << (d * i)
    return acc.to_bytes((len(poly) * d) // 8, "little")


def serialize_pk(kem_pk: dict, params: MLKEMParams = MLKEM_CHALLENGE) -> bytes:
    t_vec = kem_pk["t"]
    if len(t_vec) != params.k:
        raise ValueError(f"Expected {params.k} polynomials in pk['t'], got {len(t_vec)}")
    out = bytearray()
    for poly in t_vec:
        t_hat = ntt(poly, params.q)
        out.extend(byte_encode(t_hat, 12))
    out.extend(bytes.fromhex(kem_pk["rho"]))
    return bytes(out)


def serialize_ct(kem_ct: dict, params: MLKEMParams = MLKEM_CHALLENGE) -> bytes:
    u_vec = kem_ct["u"]
    if len(u_vec) != params.k:
        raise ValueError(f"Expected {params.k} polynomials in ct['u'], got {len(u_vec)}")
    out = bytearray()
    for poly in u_vec:
        out.extend(byte_encode(poly, params.du))
    out.extend(byte_encode(kem_ct["v"], params.dv))
    return bytes(out)


def derive_segment_key(k_master: bytes, segment_index: int) -> bytes:
    """K_seg_i = HMAC-SHA3-256(K_master, "HLS-AES128-SEG-" || uint32_be(i))[:16]."""
    if len(k_master) != 16:
        raise ValueError(f"K_master must be 16 bytes, got {len(k_master)}")
    if segment_index < 0:
        raise ValueError("segment_index must be non-negative")
    return _hmac_sha3_256(k_master, SEG_KEY_PREFIX + struct.pack(">I", segment_index))[:16]


def derive_segment_iv(segment_index: int) -> bytes:
    """IV_seg_i = uint128_be(i + 1)."""
    if segment_index < 0:
        raise ValueError("segment_index must be non-negative")
    return (segment_index + 1).to_bytes(16, "big")


def derive_all_segment_keys(k_master: bytes, num_segments: int) -> list[bytes]:
    return [derive_segment_key(k_master, i) for i in range(num_segments)]


def encrypt_segment(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def decrypt_segment(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def derive_wrapping_keys(
    shared_secret: bytes,
    kem_pk: dict,
    nonce_hex: str,
    kem_ct: dict,
    params: MLKEMParams = MLKEM_CHALLENGE,
) -> tuple[bytes, bytes]:
    
    if len(shared_secret) != 32:
        raise ValueError(f"shared_secret must be 32 bytes, got {len(shared_secret)}")

    pk_bytes = serialize_pk(kem_pk, params)
    ct_bytes = serialize_ct(kem_ct, params)
    nonce_bytes = nonce_hex.encode("utf-8")

    salt = hashlib.sha3_256(SALT_DOMAIN + pk_bytes + nonce_bytes + ct_bytes).digest()

    prk = _hmac_sha3_256(salt, shared_secret)

    kek = _hmac_sha3_256(prk, KEK_LABEL)[:16]
    iv_wrap = _hmac_sha3_256(prk, IV_LABEL)[:12]
    return kek, iv_wrap


def wrap_segment_keys(
    segment_keys: list[bytes],
    shared_secret: bytes,
    kem_pk: dict,
    nonce_hex: str,
    kem_ct: dict,
    params: MLKEMParams = MLKEM_CHALLENGE,
) -> tuple[bytes, bytes]:
    
    if any(len(k) != 16 for k in segment_keys):
        raise ValueError("All segment keys must be 16 bytes")
    plaintext = b"".join(segment_keys)
    kek, iv_wrap = derive_wrapping_keys(shared_secret, kem_pk, nonce_hex, kem_ct, params)
    ct_and_tag = AESGCM(kek).encrypt(iv_wrap, plaintext, nonce_hex.encode("utf-8"))
    return ct_and_tag[:-16], ct_and_tag[-16:]


def unwrap_segment_keys(
    wrapped_keys: bytes,
    gcm_tag: bytes,
    num_segments: int,
    shared_secret: bytes,
    kem_pk: dict,
    nonce_hex: str,
    kem_ct: dict,
    params: MLKEMParams = MLKEM_CHALLENGE,
) -> list[bytes]:
    
    if len(gcm_tag) != 16:
        raise ValueError(f"gcm_tag must be 16 bytes, got {len(gcm_tag)}")
    kek, iv_wrap = derive_wrapping_keys(shared_secret, kem_pk, nonce_hex, kem_ct, params)
    plaintext = AESGCM(kek).decrypt(iv_wrap, wrapped_keys + gcm_tag, nonce_hex.encode("utf-8"))
    if len(plaintext) != 16 * num_segments:
        raise ValueError(
            f"Unwrapped key bundle length {len(plaintext)} != 16 * {num_segments}"
        )
    return [plaintext[16 * i : 16 * (i + 1)] for i in range(num_segments)]
