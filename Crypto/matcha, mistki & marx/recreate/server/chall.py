import math
import re
import secrets
import signal
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FLAG = "flag{lol_this_is_obv_not_the_flag}"
RACES = 1465
DEADLINE = 1320
MAX_LINE = 8192
ROUNDS = 10
RATIOS = tuple((q, r) for r in (19, 23, 25, 26, 27, 29, 31, 32, 33, 34, 35, 37, 39)
               for q in range(2, r//2) if math.gcd(q, r) == 1 and 17*r <= 100*q <= 26*r)
PAIR = re.compile(rb'([1-9][0-9]{0,13})/([1-9][0-9]{0,13})')
rng = secrets.SystemRandom()


def race():
    q, r = rng.choice(RATIOS)
    g = rng.randrange(2**36, 2**38)
    marks = [0] + [i + r*rng.randrange(10, 20000) for i in range(1, r)]
    while math.gcd(*marks) != 1:
        marks[1] += r
    speeds = {g*abs(marks[i]-marks[j]) for i in range(r) for j in range(i)
              if q <= i-j <= r-q}
    for _ in range(17):
        speeds.add(g*(r*rng.randrange(1, 20000) + rng.randint(q, r-q)))

    d, threshold = r*g, q*g
    k = 1 + r*secrets.randbelow(g)
    while math.gcd(k, d) != 1:
        k = 1 + r*secrets.randbelow(g)
    bset = set()
    needed = math.ceil(math.log(4*g) / -math.log1p(-2*q/r))
    while len(bset) < needed:
        b = rng.randrange(10, g)
        if b % g and threshold <= (b*k) % d <= d-threshold:
            bset.add(b)
    return tuple(sorted(speeds | bset)), q, r


def verify(line, races, number):
    fields = line.split(b' ')
    if len(fields) != len(races) + 2 or fields[:2] != [b'FINISH', str(number).encode()]:
        return False
    for text, (speeds, q, r) in zip(fields[2:], races):
        match = PAIR.fullmatch(text)
        if not match:
            return False
        a, d = map(int, match.groups())
        if a*2 > d or math.gcd(a, d) != 1:
            return False
        clearance = d
        for v in speeds:
            z = a*v % d
            clearance = min(clearance, z, d-z)
            if clearance*r < q*d:
                return False
        if clearance*r != q*d:
            return False
    return True


def seal(key, label, payload):
    nonce = secrets.token_bytes(12)
    box = ChaCha20Poly1305(key).encrypt(nonce, payload, label)
    return b" ".join((label, nonce.hex().encode(), box.hex().encode())) + b"\n"


def play(reader, writer):
    key = secrets.token_bytes(32)
    writer.write(f"PF3 {ROUNDS} {DEADLINE} {key.hex()}\n".encode())
    base, remainder = divmod(RACES, ROUNDS)
    for number in range(1, ROUNDS + 1):
        count = base + (number <= remainder)
        races = [race() for _ in range(count)]
        rows = b"".join(
            " ".join(map(str, speeds)).encode() + b"\n"
            for speeds, _, _ in races
        )
        if number == 1:
            writer.write(f"ROUND 1 {count}\n".encode() + rows)
        else:
            writer.write(seal(key, f"LOCK {number} {count}".encode(), rows))
        writer.write(b"GO\n")
        writer.flush()

        raw = reader.readline(MAX_LINE + 1)
        if len(raw) > MAX_LINE or not raw.endswith(b"\n"):
            return
        line = raw[:-1].removesuffix(b"\r")
        if not verify(line, races, number):
            writer.write(b"REJECTED\n")
            writer.flush()
            return
        key = HKDF(hashes.SHA256(), 32, key, b"mfw when someone jokes about women: >:-(").derive(line)

    writer.write(seal(key, b"VAULT", FLAG.encode("ascii")))
    writer.flush()


def expire(signum, frame):
    raise TimeoutError


def session(reader, writer):
    signal.signal(signal.SIGALRM, expire)
    signal.alarm(DEADLINE)
    try:
        play(reader, writer)
    except TimeoutError:
        try:
            writer.write(b"TIMEOUT\n")
            writer.flush()
        except OSError:
            pass
    except ConnectionError:
        pass
    finally:
        signal.alarm(0)


session(sys.stdin.buffer, sys.stdout.buffer)
