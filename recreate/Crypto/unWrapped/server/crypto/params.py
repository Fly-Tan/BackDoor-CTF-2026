"""
Cryptographic parameter sets.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class MLDSAParams:
    name: str
    n: int
    q: int
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    d: int
    gamma1: int
    gamma2: int
    omega: int
    c_tilde_bytes: int

    @property
    def alpha(self) -> int:
        return 2 * self.gamma2

    @property
    def m_buckets(self) -> int:
        return (self.q - 1) // self.alpha


@dataclass(frozen=True)
class MLKEMParams:
    name: str
    n: int
    q: int
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int
    msg_bytes: int
    num_hints: int = 0


MLDSA_CHALLENGE = MLDSAParams(
    name="ML-DSA-128",
    n=128,
    q=8380417,
    k=2,
    l=2,
    eta=2,
    tau=39,
    beta=78,
    d=13,
    gamma1=1 << 17,
    gamma2=(8380417 - 1) // 32,
    omega=40,
    c_tilde_bytes=32,
)

MLKEM_CHALLENGE = MLKEMParams(
    name="ML-KEM-128",
    n=128,
    q=3329,
    k=2,
    eta1=3,
    eta2=2,
    du=10,
    dv=4,
    msg_bytes=16,
    num_hints=140,
)
