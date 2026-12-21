"""Local stand-in for the hidden chall_secrets module.

getRandom() returns (g, k) with pow(sum(map(int, str(g))) + k, k) == g,
matching the invariant asserted by chall.py's genRSA().

The live server draws primes in the ~900-1300 bit range from the set of
"self-descriptive perfect powers" g = b**k where digitsum(b**k) == b - k.
Enumerating k <= 400, b <= 20000 yields exactly 37 such pairs in that range;
this shim samples from them so the recreated service has the same prime-size
distribution as the live instance, and the solver works offline unchanged.
"""
import secrets
from _gk_data import PAIRS

FLAG = "flag{local_recreation_placeholder_replace_me}"


def getRandom():
    return secrets.choice(PAIRS)
