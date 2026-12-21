MASK64 = (1 << 64) - 1
RC = [0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3,
      0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b]
IV_AEAD128 = 0x1000808c0001
RATE = 16


def rotr(x, n):
    n %= 64
    return ((x >> n) | (x << (64 - n))) & MASK64 if n else x & MASK64


def permute(s, rounds):
    x0, x1, x2, x3, x4 = [v & MASK64 for v in s]
    for r in range(16 - rounds, 16):
        x2 ^= RC[r]
        # substitution layer
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1
        nx1 = MASK64 ^ x1
        nx2 = MASK64 ^ x2
        nx3 = MASK64 ^ x3
        nx4 = MASK64 ^ x4
        nx0 = MASK64 ^ x0
        row0 = x0 ^ (nx1 & x2)
        row2 = x2 ^ (nx3 & x4)
        row4 = x4 ^ (nx0 & x1)
        row1 = x1 ^ (nx2 & x3)
        row3 = x3 ^ (nx4 & x0)
        x1 = row1 ^ row0
        x3 = row3 ^ row2
        x0 = row0 ^ row4
        x4 = row4
        x2 = MASK64 ^ row2
        # linear diffusion layer
        tx0, tx1, tx2, tx3, tx4 = x0, x1, x2, x3, x4
        x0 = (tx0 ^ rotr(tx0, 19)) ^ rotr(tx0, 28)
        x1 = (tx1 ^ rotr(tx1, 61)) ^ rotr(tx1, 39)
        x2 = (tx2 ^ rotr(tx2, 1)) ^ rotr(tx2, 6)
        x3 = (tx3 ^ rotr(tx3, 10)) ^ rotr(tx3, 17)
        x4 = (tx4 ^ rotr(tx4, 7)) ^ rotr(tx4, 41)
        x0 &= MASK64; x1 &= MASK64; x2 &= MASK64; x3 &= MASK64; x4 &= MASK64
    return [x0, x1, x2, x3, x4]


def p12(s):
    return permute(s, 12)


def p8(s):
    return permute(s, 8)


def le64(b):
    return int.from_bytes(b, 'little')


def tole64(x):
    return (x & MASK64).to_bytes(8, 'little')


def pad_block(data):
    b = bytearray(data[:RATE])
    return bytes(b + b'\x00' * (RATE - len(b)))


def aead_init(key, nonce):
    k0, k1 = le64(key[:8]), le64(key[8:16])
    n0, n1 = le64(nonce[:8]), le64(nonce[8:16])
    s = [IV_AEAD128, k0, k1, n0, n1]
    s = p12(s)
    s[3] ^= k0
    s[4] ^= k1
    return s


def absorb_ad(s, ad):
    offset = 0
    for i in range(0, len(ad), RATE):
        chunk = ad[i:i + RATE]
        b = pad_block(chunk)
        w0, w1 = le64(b[:8]), le64(b[8:16])
        s[0] ^= w0
        s[1] ^= w1
        offset += len(chunk)
        if offset == RATE:
            s = p8(s)
            offset = 0
    if ad:
        # finalize associated data: 0x01 at current block offset, then p8
        blk = bytearray(RATE)
        blk[offset] = 0x01
        s[0] ^= le64(blk[:8])
        s[1] ^= le64(blk[8:16])
        s = p8(s)
    s[4] ^= (1 << 63)
    return s


def crypt(s, data, decrypt=False):
    """XOR keystream into data blocks. The state absorbs the CIPHERTEXT block
    (C || 0x01 || 0*) for the final partial block, exactly as NIST SP 800-232
    specifies, so encryption and decryption reach identical final states."""
    out = bytearray()
    for i in range(0, len(data), RATE):
        chunk = data[i:i + RATE]
        full = (len(chunk) == RATE)
        z0 = s[0] ^ le64(chunk[:8])
        z1 = s[1] ^ le64(chunk[8:16])
        stream = tole64(z0) + tole64(z1)
        out += stream[:len(chunk)]
        # the ciphertext block that gets absorbed into the state
        ct_block = bytes(chunk) if decrypt else stream[:len(chunk)]
        if full:
            s[0] = le64(ct_block[:8])
            s[1] = le64(ct_block[8:16])
            s = p8(s)
        else:
            padded = bytearray(RATE)
            padded[:len(ct_block)] = ct_block
            padded[len(ct_block)] = 0x01
            s[0] = le64(padded[:8])
            s[1] = le64(padded[8:16])
    return bytes(out), s


def finalize_cipher(s, data_len):
    # The final partial block (if any) was already padded inside crypt().
    # An empty plaintext/ciphertext has no block, so pad an empty block here.
    if data_len % RATE == 0:
        s[0] ^= 1
    return s


def ascon_encrypt(key, nonce, ad, pt):
    k0, k1 = le64(key[:8]), le64(key[8:16])
    s = absorb_ad(aead_init(key, nonce), ad)
    ct, s = crypt(s, pt, decrypt=False)
    s = finalize_cipher(s, len(pt))
    s[2] ^= k0
    s[3] ^= k1
    s = p12(s)
    tag = tole64(s[3] ^ k0) + tole64(s[4] ^ k1)
    return ct, tag


def ascon_tag(key, nonce, ad, pt=b''):
    return ascon_encrypt(key, nonce, ad, pt)[1]


def ascon_decrypt(key, nonce, ad, ct, tag):
    k0, k1 = le64(key[:8]), le64(key[8:16])
    s = absorb_ad(aead_init(key, nonce), ad)
    pt, s = crypt(s, ct, decrypt=True)
    s = finalize_cipher(s, len(ct))
    s[2] ^= k0
    s[3] ^= k1
    s = p12(s)
    calc = tole64(s[3] ^ k0) + tole64(s[4] ^ k1)
    return pt, calc == tag


if __name__ == '__main__':
    import json
    tv = json.load(open('test_vector.json'))
    k = bytes.fromhex(tv['key_hex'])
    n = bytes.fromhex(tv['nonce_hex'])
    ad = tv['associated_data_ascii'].encode()
    t = ascon_tag(k, n, ad)
    print('computed', t.hex(), 'expected', tv['expected_tag_hex'])
    print('LE', t[::-1].hex(), 'expected LE', tv['expected_verilog_tag_le'])
