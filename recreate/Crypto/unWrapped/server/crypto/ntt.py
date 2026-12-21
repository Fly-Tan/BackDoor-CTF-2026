"""
Negacyclic Number Theoretic Transform (NTT) and polynomial ring arithmetic
over R_q = Z_q[X] / (X^N + 1).
"""

from functools import lru_cache


def _bit_reverse(val: int, bits: int) -> int:
    res = 0
    for _ in range(bits):
        res = (res << 1) | (val & 1)
        val >>= 1
    return res


def _find_primitive_root(order: int, q: int) -> int:
    """Find the smallest primitive `order`-th root of unity modulo prime q."""
    if (q - 1) % order != 0:
        raise ValueError(f"Order {order} does not divide q - 1 = {q - 1}")
    exp = (q - 1) // order
    half = order // 2
    for g in range(2, q):
        psi = pow(g, exp, q)
        if pow(psi, half, q) == q - 1:
            return psi
    raise RuntimeError(f"No primitive {order}-th root found mod {q}")


@lru_cache(maxsize=8)
def _ntt_tables(n: int, q: int) -> tuple[tuple[int, ...], int]:
    """Precompute bit-reversed powers of psi and N^{-1} mod q for complete NTT."""
    psi = _find_primitive_root(2 * n, q)
    log_n = n.bit_length() - 1
    zetas = [pow(psi, _bit_reverse(k, log_n), q) for k in range(n)]
    n_inv = pow(n, q - 2, q)
    return tuple(zetas), n_inv


@lru_cache(maxsize=4)
def _mlkem256_tables(q: int = 3329) -> tuple[tuple[int, ...], tuple[int, ...], int]:
    """Precompute FIPS 203 incomplete NTT zetas for N=256, q=3329."""
    psi = _find_primitive_root(256, q)
    zetas = [pow(psi, _bit_reverse(k, 7), q) for k in range(128)]
    base_zetas = [pow(psi, 2 * _bit_reverse(k, 7) + 1, q) for k in range(128)]
    inv_128 = pow(128, q - 2, q)
    return tuple(zetas), tuple(base_zetas), inv_128


def ntt(poly: list[int], q: int) -> list[int]:
    """Forward negacyclic NTT over Z_q[X]/(X^N + 1)."""
    n = len(poly)
    a = [c % q for c in poly]

    if (q - 1) % (2 * n) == 0:
        zetas, _ = _ntt_tables(n, q)
        k = 1
        length = n >> 1
        while length >= 1:
            for start in range(0, n, 2 * length):
                zeta = zetas[k]
                k += 1
                for j in range(start, start + length):
                    t = (zeta * a[j + length]) % q
                    a[j + length] = (a[j] - t) % q
                    a[j] = (a[j] + t) % q
            length >>= 1
        return a

    if n == 256 and q == 3329:
        zetas, _, _ = _mlkem256_tables(q)
        k = 1
        length = 128
        while length >= 2:
            for start in range(0, 256, 2 * length):
                zeta = zetas[k]
                k += 1
                for j in range(start, start + length):
                    t = (zeta * a[j + length]) % q
                    a[j + length] = (a[j] - t) % q
                    a[j] = (a[j] + t) % q
            length >>= 1
        return a

    raise ValueError(f"Unsupported (n={n}, q={q}) for NTT")


def intt(poly_hat: list[int], q: int) -> list[int]:
    """Inverse negacyclic NTT over Z_q[X]/(X^N + 1)."""
    n = len(poly_hat)
    a = [c % q for c in poly_hat]

    if (q - 1) % (2 * n) == 0:
        zetas, n_inv = _ntt_tables(n, q)
        k = n - 1
        length = 1
        while length < n:
            for start in range(0, n, 2 * length):
                zeta = zetas[k]
                k -= 1
                for j in range(start, start + length):
                    t = a[j]
                    a[j] = (t + a[j + length]) % q
                    a[j + length] = ((a[j + length] - t) * zeta) % q
            length <<= 1
        return [(c * n_inv) % q for c in a]

    if n == 256 and q == 3329:
        zetas, _, inv_128 = _mlkem256_tables(q)
        k = 127
        length = 2
        while length <= 128:
            for start in range(0, 256, 2 * length):
                zeta = zetas[k]
                k -= 1
                for j in range(start, start + length):
                    t = a[j]
                    a[j] = (t + a[j + length]) % q
                    a[j + length] = ((a[j + length] - t) * zeta) % q
            length <<= 1
        return [(c * inv_128) % q for c in a]

    raise ValueError(f"Unsupported (n={n}, q={q}) for INTT")


def ntt_mul(a_hat: list[int], b_hat: list[int], q: int) -> list[int]:
    """Pointwise multiplication in NTT domain."""
    n = len(a_hat)
    if (q - 1) % (2 * n) == 0:
        return [(x * y) % q for x, y in zip(a_hat, b_hat)]

    if n == 256 and q == 3329:
        _, base_zetas, _ = _mlkem256_tables(q)
        out = [0] * 256
        for i in range(128):
            a0, a1 = a_hat[2 * i], a_hat[2 * i + 1]
            b0, b1 = b_hat[2 * i], b_hat[2 * i + 1]
            zeta = base_zetas[i]
            out[2 * i] = (a0 * b0 + a1 * b1 * zeta) % q
            out[2 * i + 1] = (a0 * b1 + a1 * b0) % q
        return out

    raise ValueError(f"Unsupported (n={n}, q={q}) for NTT multiplication")


def poly_add(a: list[int], b: list[int], q: int) -> list[int]:
    return [(x + y) % q for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int], q: int) -> list[int]:
    return [(x - y) % q for x, y in zip(a, b)]


def negacyclic_matrix(poly: list[int], q: int | None = None) -> list[list[int]]:
    """
    Build the N x N negacyclic multiplication matrix M for `poly` mod (X^N + 1)
    such that (M @ v) equals the coefficient vector of (poly * v) mod (X^N + 1).
    """
    n = len(poly)
    mat = [[0] * n for _ in range(n)]
    for col in range(n):
        for row in range(n):
            idx = row - col
            if idx >= 0:
                val = poly[idx]
            else:
                val = -poly[idx + n]
            mat[row][col] = val % q if q is not None else val
    return mat
