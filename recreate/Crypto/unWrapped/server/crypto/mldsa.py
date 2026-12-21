"""
ML-DSA implementation over R_q = Z_q[X]/(X^N + 1).
"""

import hashlib
from .params import MLDSAParams, MLDSA_CHALLENGE
from .ntt import ntt, intt, ntt_mul, poly_add, poly_sub


def _shake128(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_128(data).digest(out_len)


def _shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def _mod_pm(x: int, m: int) -> int:
    r = x % m
    if r > (m >> 1):
        r -= m
    return r


def power2_round(r: int, d: int, q: int) -> tuple[int, int]:
    r_plus = r % q
    r0 = _mod_pm(r_plus, 1 << d)
    r1 = (r_plus - r0) >> d
    return r1, r0


def decompose(r: int, alpha: int, q: int) -> tuple[int, int]:
    r_plus = r % q
    r0 = _mod_pm(r_plus, alpha)
    if r_plus - r0 == q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (r_plus - r0) // alpha
    return r1, r0


def high_bits(r: int, alpha: int, q: int) -> int:
    return decompose(r, alpha, q)[0]


def low_bits(r: int, alpha: int, q: int) -> int:
    return decompose(r, alpha, q)[1]


def make_hint(z_hint: int, r: int, alpha: int, q: int) -> int:
    r1 = high_bits(r, alpha, q)
    v1 = high_bits((r + z_hint) % q, alpha, q)
    return 1 if r1 != v1 else 0


def use_hint(h: int, r: int, alpha: int, q: int) -> int:
    m = (q - 1) // alpha
    r1, r0 = decompose(r, alpha, q)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _rej_ntt_poly(rho: bytes, i: int, j: int, n: int, q: int) -> list[int]:
    seed = rho + bytes([j, i])
    stream = _shake128(seed, 5 * n)
    coeffs = []
    pos = 0
    while len(coeffs) < n:
        if pos + 3 > len(stream):
            stream += _shake128(seed + len(stream).to_bytes(2, "little"), 3 * n)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        val = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)
        if val < q:
            coeffs.append(val)
    return coeffs


def _rej_bounded_poly(rho_prime: bytes, nonce: int, eta: int, n: int, q: int) -> list[int]:
    seed = rho_prime + nonce.to_bytes(2, "little")
    stream = _shake256(seed, 2 * n)
    coeffs = []
    pos = 0
    while len(coeffs) < n:
        if pos >= len(stream):
            stream += _shake256(seed + len(stream).to_bytes(2, "little"), n)
        byte = stream[pos]
        pos += 1
        for nibble in (byte & 0x0F, byte >> 4):
            if eta == 2 and nibble < 15:
                coeffs.append((2 - (nibble % 5)) % q)
                if len(coeffs) == n:
                    break
            elif eta == 4 and nibble < 9:
                coeffs.append((4 - nibble) % q)
                if len(coeffs) == n:
                    break
    return coeffs


def expand_a(rho: bytes, params: MLDSAParams) -> list[list[list[int]]]:
    return [
        [_rej_ntt_poly(rho, i, j, params.n, params.q) for j in range(params.l)]
        for i in range(params.k)
    ]


def expand_s(rho_prime: bytes, params: MLDSAParams) -> tuple[list[list[int]], list[list[int]]]:
    s1 = [_rej_bounded_poly(rho_prime, idx, params.eta, params.n, params.q) for idx in range(params.l)]
    s2 = [
        _rej_bounded_poly(rho_prime, params.l + idx, params.eta, params.n, params.q)
        for idx in range(params.k)
    ]
    return s1, s2


def expand_mask(rho_prime: bytes, kappa: int, params: MLDSAParams) -> list[list[int]]:
    bits_per_coeff = params.gamma1.bit_length()
    mask = (1 << bits_per_coeff) - 1
    bytes_per_poly = (params.n * bits_per_coeff + 7) // 8
    y = []
    for idx in range(params.l):
        seed = rho_prime + (kappa + idx).to_bytes(2, "little")
        buf = _shake256(seed, bytes_per_poly)
        val = int.from_bytes(buf, "little")
        poly = []
        for i in range(params.n):
            raw = (val >> (bits_per_coeff * i)) & mask
            poly.append((params.gamma1 - raw) % params.q)
        y.append(poly)
    return y


def sample_in_ball(c_tilde: bytes, params: MLDSAParams) -> list[int]:
    stream = _shake256(c_tilde, 8 + 4 * params.n)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * params.n
    for i in range(params.n - params.tau, params.n):
        while True:
            if pos >= len(stream):
                stream += _shake256(c_tilde + len(stream).to_bytes(2, "little"), params.n)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        sign_bit = signs & 1
        signs >>= 1
        c[j] = (params.q - 1) if sign_bit else 1
    return c


def pack_z_poly(poly: list[int], params: MLDSAParams) -> bytes:
    slot_bits = 21
    total_bytes = (params.n * slot_bits + 7) // 8
    acc = 0
    for i, c in enumerate(poly):
        z_signed = c - params.q if c > (params.q >> 1) else c
        encoded = params.gamma1 - z_signed
        if not (-(1 << 20) <= encoded < (1 << 20)):
            raise ValueError(f"z coefficient out of range: {z_signed}")
        acc |= (encoded & 0x1FFFFF) << (slot_bits * i)
    return acc.to_bytes(total_bytes, "little")


def unpack_z_poly(buf: bytes, params: MLDSAParams) -> tuple[list[int], list[int]]:
    slot_bits = 21
    check_mask = (1 << params.gamma1.bit_length()) - 1
    bit_buf = int.from_bytes(buf, "little")
    z_ntt = []
    z_chk = []
    for i in range(params.n):
        raw = (bit_buf >> (slot_bits * i)) & 0x1FFFFF
        if raw & 0x100000:
            raw -= 0x200000
        masked = raw & check_mask
        z_chk.append(params.gamma1 - masked)
        z_ntt.append((params.gamma1 - raw) % params.q)
    return z_ntt, z_chk


def encode_w1(w1: list[list[int]], params: MLDSAParams) -> bytes:
    bits = (params.m_buckets - 1).bit_length()
    out = bytearray()
    for poly in w1:
        acc = 0
        for i, c in enumerate(poly):
            acc |= (c & ((1 << bits) - 1)) << (bits * i)
        out.extend(acc.to_bytes((params.n * bits + 7) // 8, "little"))
    return bytes(out)


def encode_pk(rho: bytes, t1: list[list[int]], params: MLDSAParams) -> bytes:
    bits = 23 - params.d
    out = bytearray(rho)
    for poly in t1:
        acc = 0
        for i, c in enumerate(poly):
            acc |= (c & ((1 << bits) - 1)) << (bits * i)
        out.extend(acc.to_bytes((params.n * bits + 7) // 8, "little"))
    return bytes(out)


def _norm_inf(vec: list[list[int]], q: int) -> int:
    half = q >> 1
    mx = 0
    for poly in vec:
        for c in poly:
            v = abs(c - q if c > half else c)
            if v > mx:
                mx = v
    return mx


def keygen(seed: bytes, params: MLDSAParams = MLDSA_CHALLENGE) -> tuple[dict, dict]:
    """Generate ML-DSA keypair (pk_dict, sk_dict) from a 32-byte seed."""
    expanded = _shake256(seed, 128)
    rho, rho_prime, key_k = expanded[:32], expanded[32:96], expanded[96:128]

    a_hat = expand_a(rho, params)
    s1, s2 = expand_s(rho_prime, params)
    s1_hat = [ntt(p, params.q) for p in s1]

    t = []
    for i in range(params.k):
        acc_hat = [0] * params.n
        for j in range(params.l):
            acc_hat = poly_add(acc_hat, ntt_mul(a_hat[i][j], s1_hat[j], params.q), params.q)
        t.append(poly_add(intt(acc_hat, params.q), s2[i], params.q))

    t1, t0 = [], []
    for poly in t:
        p1, p0 = [], []
        for c in poly:
            r1, r0 = power2_round(c, params.d, params.q)
            p1.append(r1)
            p0.append(r0 % params.q)
        t1.append(p1)
        t0.append(p0)

    pk_bytes = encode_pk(rho, t1, params)
    tr = _shake256(pk_bytes, 64)

    pk = {"rho": rho.hex(), "t1": t1, "tr": tr.hex()}
    sk = {
        "rho": rho.hex(),
        "key_k": key_k.hex(),
        "tr": tr.hex(),
        "s1": s1,
        "s2": s2,
        "t0": t0,
    }
    return pk, sk


def sign(sk: dict, msg: bytes, params: MLDSAParams = MLDSA_CHALLENGE) -> dict:
    """Deterministic ML-DSA signing with Fiat-Shamir with Aborts."""
    rho = bytes.fromhex(sk["rho"])
    key_k = bytes.fromhex(sk["key_k"])
    tr = bytes.fromhex(sk["tr"])

    a_hat = expand_a(rho, params)
    s1_hat = [ntt(p, params.q) for p in sk["s1"]]
    s2_hat = [ntt(p, params.q) for p in sk["s2"]]
    t0_hat = [ntt(p, params.q) for p in sk["t0"]]

    mu = _shake256(tr + msg, 64)
    rho_prime = _shake256(key_k + mu, 64)

    kappa = 0
    while True:
        y = expand_mask(rho_prime, kappa, params)
        kappa += params.l

        y_hat = [ntt(p, params.q) for p in y]
        w = []
        for i in range(params.k):
            acc_hat = [0] * params.n
            for j in range(params.l):
                acc_hat = poly_add(acc_hat, ntt_mul(a_hat[i][j], y_hat[j], params.q), params.q)
            w.append(intt(acc_hat, params.q))

        w1 = [[high_bits(c, params.alpha, params.q) for c in poly] for poly in w]
        c_tilde = _shake256(mu + encode_w1(w1, params), params.c_tilde_bytes)
        c_poly = sample_in_ball(c_tilde, params)
        c_hat = ntt(c_poly, params.q)

        cs1 = [intt(ntt_mul(c_hat, s1_hat[j], params.q), params.q) for j in range(params.l)]
        z = [poly_add(y[j], cs1[j], params.q) for j in range(params.l)]
        if _norm_inf(z, params.q) >= params.gamma1 - params.beta:
            continue

        cs2 = [intt(ntt_mul(c_hat, s2_hat[i], params.q), params.q) for i in range(params.k)]
        r0_vec = [poly_sub(w[i], cs2[i], params.q) for i in range(params.k)]
        w0_check = [[low_bits(c, params.alpha, params.q) % params.q for c in poly] for poly in r0_vec]
        if _norm_inf(w0_check, params.q) >= params.gamma2 - params.beta:
            continue

        ct0 = [intt(ntt_mul(c_hat, t0_hat[i], params.q), params.q) for i in range(params.k)]
        if _norm_inf(ct0, params.q) >= params.gamma2:
            continue

        h = []
        hint_weight = 0
        for i in range(params.k):
            h_poly = []
            for j in range(params.n):
                neg_ct0 = (-ct0[i][j]) % params.q
                r_val = (r0_vec[i][j] + ct0[i][j]) % params.q
                bit = make_hint(neg_ct0, r_val, params.alpha, params.q)
                h_poly.append(bit)
                hint_weight += bit
            h.append(h_poly)

        if hint_weight > params.omega:
            continue

        z_bytes = [pack_z_poly(poly, params).hex() for poly in z]
        return {"c_tilde": c_tilde.hex(), "z": z_bytes, "h": h}


def verify(pk: dict, msg: bytes, sig: dict, params: MLDSAParams = MLDSA_CHALLENGE) -> bool:
    """Verify ML-DSA signature against public key pk and message msg."""
    rho = bytes.fromhex(pk["rho"])
    t1 = pk["t1"]
    pk_bytes = encode_pk(rho, t1, params)
    tr = _shake256(pk_bytes, 64)
    mu = _shake256(tr + msg, 64)

    c_tilde = bytes.fromhex(sig["c_tilde"])
    if len(c_tilde) != params.c_tilde_bytes:
        return False

    if len(sig["z"]) != params.l or len(sig["h"]) != params.k:
        return False

    z_ntt_polys = []
    for poly_hex in sig["z"]:
        z_ntt, z_chk = unpack_z_poly(bytes.fromhex(poly_hex), params)
        if len(z_chk) != params.n:
            return False
        if any(abs(val) >= params.gamma1 - params.beta for val in z_chk):
            return False
        z_ntt_polys.append(z_ntt)

    hint_weight = 0
    for h_poly in sig["h"]:
        if len(h_poly) != params.n or any(bit not in (0, 1) for bit in h_poly):
            return False
        hint_weight += sum(h_poly)
    if hint_weight > params.omega:
        return False

    a_hat = expand_a(rho, params)
    c_poly = sample_in_ball(c_tilde, params)
    c_hat = ntt(c_poly, params.q)
    z_hat = [ntt(p, params.q) for p in z_ntt_polys]

    w1_prime = []
    for i in range(params.k):
        az_hat = [0] * params.n
        for j in range(params.l):
            az_hat = poly_add(az_hat, ntt_mul(a_hat[i][j], z_hat[j], params.q), params.q)
        az = intt(az_hat, params.q)

        t1_scaled = [(c << params.d) % params.q for c in t1[i]]
        ct1_2d = intt(ntt_mul(c_hat, ntt(t1_scaled, params.q), params.q), params.q)
        r_poly = poly_sub(az, ct1_2d, params.q)

        w1_poly = [
            use_hint(sig["h"][i][j], r_poly[j], params.alpha, params.q)
            for j in range(params.n)
        ]
        w1_prime.append(w1_poly)

    c_tilde_calc = _shake256(mu + encode_w1(w1_prime, params), params.c_tilde_bytes)
    return c_tilde == c_tilde_calc
