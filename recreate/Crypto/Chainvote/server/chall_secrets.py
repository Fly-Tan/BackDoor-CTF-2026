"""Local stand-in for the hidden chall_secrets module.
getRandom() returns (g, k) such that pow(sum(map(int,str(g)))+k, k) == g,
matching the invariant asserted by chall.py's genRSA().
"""
import secrets

FLAG = "flag{local_recreation_placeholder_replace_me}"


def getRandom():
    # Search small k and bases b = digitsum(g)+k satisfying b**k == g.
    # Equivalent: find g that is a perfect k-th power with base b and
    # digitsum(g) == b - k. Brute-force b for k in 1..8.
    while True:
        k = secrets.choice([2, 3, 4, 5, 6, 7])
        # take a random base, compute g = b**k, check digitsum(g)+k == b
        b = secrets.randbelow(200000) + 2
        g = b ** k
        if sum(map(int, str(g))) + k == b:
            return g, k
