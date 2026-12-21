"""
ML-KEM implementation over R_q = Z_q[X]/(X^N + 1).
"""

import hashlib
from .params import MLKEMParams, MLKEM_CHALLENGE
from .ntt import ntt, intt, ntt_mul, poly_add, poly_sub, negacyclic_matrix


def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _sha3_512(data: bytes) -> bytes:
    return hashlib.sha3_512(data).digest()


def _shake128(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_128(data).digest(out_len)


def _shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def _parity_indices(rho: bytes, params: MLKEMParams) -> set[int]:
    total = params.k * params.n
    if params.num_hints <= 0:
        return set()
    indices = list(range(total))
    stream = _shake256(rho + b"pk-parity-idx", 4 * total)
    for i in range(total - 1, 0, -1):
        rnd = int.from_bytes(stream[4 * i : 4 * (i + 1)], "little")
        j = rnd % (i + 1)
        indices[i], indices[j] = indices[j], indices[i]
    return set(indices[: params.num_hints])


def _pack_parity_tag(rho: bytes, residues: list[int], params: MLKEMParams) -> str:
    total = params.k * params.n
    selected = _parity_indices(rho, params)
    pad_stream = _shake256(rho + b"pk-parity-pad", total)
    acc = 0
    for idx in range(total):
        if idx in selected:
            val = residues[idx] & 0x7F
        else:
            val = pad_stream[idx] & 0x7F
        acc |= val << (7 * idx)
    return acc.to_bytes((total * 7 + 7) // 8, "little").hex()


def _cbd(eta: int, buf: bytes, n: int, q: int) -> list[int]:
    bit_buf = int.from_bytes(buf, "little")
    coeffs = []
    for i in range(n):
        a = sum((bit_buf >> (2 * i * eta + j)) & 1 for j in range(eta))
        b = sum((bit_buf >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        coeffs.append((a - b) % q)
    return coeffs


def _sample_ntt_matrix(rho: bytes, k: int, n: int, q: int, transpose: bool = False) -> list[list[list[int]]]:
    mat = [[None] * k for _ in range(k)]
    for i in range(k):
        for j in range(k):
            idx_bytes = bytes([i, j]) if transpose else bytes([j, i])
            stream = _shake128(rho + idx_bytes, 3 * n)
            coeffs = []
            pos = 0
            while len(coeffs) < n:
                if pos + 3 > len(stream):
                    stream += _shake128(rho + idx_bytes + len(stream).to_bytes(2, "little"), 2 * n)
                b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
                pos += 3
                d1 = b0 | ((b1 & 0x0F) << 8)
                d2 = (b1 >> 4) | (b2 << 4)
                if d1 < q:
                    coeffs.append(d1)
                if d2 < q and len(coeffs) < n:
                    coeffs.append(d2)
            mat[i][j] = coeffs
    return mat


def _compress_poly(poly: list[int], d: int, q: int) -> list[int]:
    scale = 1 << d
    return [(((c * scale + (q >> 1)) // q) & (scale - 1)) for c in poly]


def _decompress_poly(poly: list[int], d: int, q: int) -> list[int]:
    scale = 1 << d
    return [((c * q + (scale >> 1)) >> d) % q for c in poly]


def _encode_msg(msg: bytes, n: int, q: int) -> list[int]:
    half_q = (q + 1) >> 1
    bit_buf = int.from_bytes(msg, "little")
    return [half_q if ((bit_buf >> i) & 1) else 0 for i in range(n)]


def _decode_msg(poly: list[int], n: int, q: int) -> bytes:
    out_int = 0
    for i in range(n):
        bit = (((poly[i] << 1) + (q >> 1)) // q) & 1
        out_int |= bit << i
    return out_int.to_bytes(n // 8, "little")


def _serialize_pk(rho: bytes, t_vec: list[list[int]], params: MLKEMParams) -> bytes:
    out = bytearray(rho)
    for poly in t_vec:
        acc = 0
        for i, c in enumerate(poly):
            acc |= (c & 0xFFF) << (12 * i)
        out.extend(acc.to_bytes((params.n * 12) // 8, "little"))
    return bytes(out)


def _exact_matvec_int(a_hat: list[list[list[int]]], s_vec: list[list[int]], e_vec: list[list[int]], params: MLKEMParams) -> list[int]:
    a_coeff = [[intt(a_hat[i][j], params.q) for j in range(params.k)] for i in range(params.k)]
    half_q = params.q >> 1
    s_signed = [c - params.q if c > half_q else c for poly in s_vec for c in poly]
    e_signed = [c - params.q if c > half_q else c for poly in e_vec for c in poly]

    acc = [0] * (params.k * params.n)
    for i in range(params.k):
        for j in range(params.k):
            m_ij = negacyclic_matrix(a_coeff[i][j])
            for r in range(params.n):
                row_idx = i * params.n + r
                col_base = j * params.n
                acc[row_idx] += sum(m_ij[r][c] * s_signed[col_base + c] for c in range(params.n))
    for idx in range(params.k * params.n):
        acc[idx] += e_signed[idx]
    return acc


def keygen(seed: bytes, params: MLKEMParams = MLKEM_CHALLENGE) -> tuple[dict, dict]:
    """Generate ML-KEM keypair (pk_dict, sk_dict) from a 32-byte seed."""
    g_out = _sha3_512(seed + bytes([params.k]))
    rho, sigma = g_out[:32], g_out[32:64]

    a_hat = _sample_ntt_matrix(rho, params.k, params.n, params.q, transpose=False)
    nonce = 0
    s_vec = []
    for _ in range(params.k):
        buf = _shake256(sigma + bytes([nonce]), (params.n * 2 * params.eta1) // 8)
        s_vec.append(_cbd(params.eta1, buf, params.n, params.q))
        nonce += 1

    e_vec = []
    for _ in range(params.k):
        buf = _shake256(sigma + bytes([nonce]), (params.n * 2 * params.eta1) // 8)
        e_vec.append(_cbd(params.eta1, buf, params.n, params.q))
        nonce += 1

    acc_int = _exact_matvec_int(a_hat, s_vec, e_vec, params)
    t_flat = [val % params.q for val in acc_int]
    parity_vals = [val & 0x7F for val in acc_int]

    t_vec = [t_flat[i * params.n : (i + 1) * params.n] for i in range(params.k)]
    parity_tag = _pack_parity_tag(rho, parity_vals, params)

    pk_bytes = _serialize_pk(rho, t_vec, params)
    pk_hash = _sha3_256(pk_bytes)
    z_implicit = _sha3_256(seed + b"implicit-reject")[: params.msg_bytes]

    pk = {"rho": rho.hex(), "t": t_vec, "pk_parity_tag": parity_tag}
    sk = {
        "s": s_vec,
        "pk": pk,
        "pk_hash": pk_hash.hex(),
        "z": z_implicit.hex(),
    }
    return pk, sk


def _pke_encrypt(pk: dict, msg: bytes, coins: bytes, params: MLKEMParams) -> dict:
    rho = bytes.fromhex(pk["rho"])
    t_vec = pk["t"]

    at_hat = _sample_ntt_matrix(rho, params.k, params.n, params.q, transpose=True)
    t_hat = [ntt(p, params.q) for p in t_vec]

    nonce = 0
    r_vec = []
    for _ in range(params.k):
        buf = _shake256(coins + bytes([nonce]), (params.n * 2 * params.eta1) // 8)
        r_vec.append(_cbd(params.eta1, buf, params.n, params.q))
        nonce += 1

    e1_vec = []
    for _ in range(params.k):
        buf = _shake256(coins + bytes([nonce]), (params.n * 2 * params.eta2) // 8)
        e1_vec.append(_cbd(params.eta2, buf, params.n, params.q))
        nonce += 1

    buf_e2 = _shake256(coins + bytes([nonce]), (params.n * 2 * params.eta2) // 8)
    e2 = _cbd(params.eta2, buf_e2, params.n, params.q)

    r_hat = [ntt(p, params.q) for p in r_vec]
    u_vec = []
    for i in range(params.k):
        acc_hat = [0] * params.n
        for j in range(params.k):
            acc_hat = poly_add(acc_hat, ntt_mul(at_hat[i][j], r_hat[j], params.q), params.q)
        u_poly = poly_add(intt(acc_hat, params.q), e1_vec[i], params.q)
        u_vec.append(_compress_poly(u_poly, params.du, params.q))

    tr_hat = [0] * params.n
    for j in range(params.k):
        tr_hat = poly_add(tr_hat, ntt_mul(t_hat[j], r_hat[j], params.q), params.q)
    v_poly = poly_add(poly_add(intt(tr_hat, params.q), e2, params.q), _encode_msg(msg, params.n, params.q), params.q)
    v_comp = _compress_poly(v_poly, params.dv, params.q)

    return {"u": u_vec, "v": v_comp}


def _pke_decrypt(s_vec: list[list[int]], ct: dict, params: MLKEMParams) -> bytes:
    u_vec = [_decompress_poly(p, params.du, params.q) for p in ct["u"]]
    v_poly = _decompress_poly(ct["v"], params.dv, params.q)

    s_hat = [ntt(p, params.q) for p in s_vec]
    u_hat = [ntt(p, params.q) for p in u_vec]

    su_hat = [0] * params.n
    for j in range(params.k):
        su_hat = poly_add(su_hat, ntt_mul(s_hat[j], u_hat[j], params.q), params.q)
    w_poly = poly_sub(v_poly, intt(su_hat, params.q), params.q)
    return _decode_msg(w_poly, params.n, params.q)


def encaps(pk: dict, random_coins: bytes, params: MLKEMParams = MLKEM_CHALLENGE) -> tuple[dict, bytes]:
    """ML-KEM Encapsulate: returns (ciphertext_dict, shared_secret_bytes)."""
    m = random_coins[: params.msg_bytes]
    pk_bytes = _serialize_pk(bytes.fromhex(pk["rho"]), pk["t"], params)
    g_out = _sha3_512(m + _sha3_256(pk_bytes))
    shared_secret, coins = g_out[:32], g_out[32:64]
    ct = _pke_encrypt(pk, m, coins, params)
    return ct, shared_secret


def decaps(sk: dict, ct: dict, params: MLKEMParams = MLKEM_CHALLENGE) -> bytes:
    """ML-KEM Decapsulate with Fujisaki-Okamoto implicit rejection."""
    m_prime = _pke_decrypt(sk["s"], ct, params)
    pk_hash = bytes.fromhex(sk["pk_hash"])
    g_out = _sha3_512(m_prime + pk_hash)
    k_prime, coins_prime = g_out[:32], g_out[32:64]

    ct_prime = _pke_encrypt(sk["pk"], m_prime, coins_prime, params)
    if ct_prime == ct:
        return k_prime
    return _shake256(bytes.fromhex(sk["z"]) + str(ct).encode(), 32)
