"""Chapter 5: Building AES

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 5 (runs Chapters 1-4 first).
"""

# ── 5.2 Multiplying Bytes: The Finite Field GF(2^8) ────────


def gmul(a, b):
    """Multiply in GF(2^8) (remainder mod m(x))"""
    p = 0
    while b:
        if b & 1:
            # add a
            p ^= a
        # multiply a by x
        a <<= 1
        if a & 0x100:
            # degree-8 term -> subtract m(x)
            a ^= 0x11B
        b >>= 1
    return p


def ginv(a):
    """Inverse: a^254 (take the inverse of 0 as 0)"""
    r = 1
    for _ in range(254):
        r = gmul(r, a)
    return r if a else 0


print(f"57 × 83 = {gmul(0x57, 0x83):02x}")
print(f"inverse of 53 = {ginv(0x53):02x}")
print(f"53 × ca = {gmul(0x53, 0xCA):02x}")


# ── 5.3 Building the S-Box ────────


def rotl8(x, n):
    """Rotate one byte left by n bits"""
    return ((x << n) | (x >> (8 - n))) & 0xFF


def make_sbox():
    box = []
    for a in range(256):
        b = ginv(a)
        s = b ^ 0x63
        for n in range(1, 5):
            s ^= rotl8(b, n)
        box.append(s)
    return box


S_AES = make_sbox()
INV_S = [S_AES.index(v) for v in range(256)]
print(f"S[00] = {S_AES[0x00]:02x}")
print(f"S[53] = {S_AES[0x53]:02x}")


best = 0
for dx in range(1, 256):
    out = Counter(S_AES[x] ^ S_AES[x ^ dx]
                  for x in range(256))
    best = max(best, max(out.values()))
print(f"largest entry in the table {best} / 256")


# ── 5.4 The Four Operations ────────


def shift_rows(s, sign=1):
    """Rotate row r left by r (sign=-1 undoes it)"""
    return [s[r + 4 * ((c + sign * r) % 4)]
            for c in range(4) for r in range(4)]


def mix_columns(s, m=(2, 3, 1, 1)):
    """Mix each column's 4 bytes (other m: inverse)"""
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            v = 0
            for i in range(4):
                v ^= gmul(m[i], col[(r + i) % 4])
            out.append(v)
    return out


def add_key(s, k):
    return [a ^ b for a, b in zip(s, k)]


# ── 5.5 Expanding the Key ────────


RCON = [0x01, 0x02, 0x04, 0x08, 0x10,
        0x20, 0x40, 0x80, 0x1B, 0x36]


def expand_key(key):
    """Make 11 round keys from a 16-byte key"""
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            # rotate by one byte
            t = t[1:] + t[:1]
            # S-box
            t = [S_AES[b] for b in t]
            # per-round constant
            t[0] ^= RCON[i // 4 - 1]
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], [])
            for r in range(11)]


# ── 5.6 Putting It Together and Checking Against the Standard ────────


def aes_encrypt(block, key):
    """Encrypt 16 bytes with AES-128"""
    assert len(block) == 16 and len(key) == 16
    rk = expand_key(key)
    s = add_key(list(block), rk[0])
    for r in range(1, 11):
        s = [S_AES[b] for b in s]
        s = shift_rows(s)
        if r < 10:
            s = mix_columns(s)
        s = add_key(s, rk[r])
    return bytes(s)


# Test vector from FIPS 197, Appendix C.1
# 00 01 02 ... 0f
key = bytes(range(16))
pt = bytes.fromhex("0011223344556677"
                   "8899aabbccddeeff")
ct = aes_encrypt(pt, key)
print("ours", ct.hex())
print("FIPS", "69c4e0d86a7b0430d8cdb78070b4c55a")


def aes_decrypt(block, key):
    """Decrypt 16 bytes with AES-128"""
    assert len(block) == 16 and len(key) == 16
    rk = expand_key(key)
    s = add_key(list(block), rk[10])
    for r in range(9, -1, -1):
        s = shift_rows(s, -1)
        s = [INV_S[b] for b in s]
        s = add_key(s, rk[r])
        if r > 0:
            s = mix_columns(s, (14, 11, 13, 9))
    return bytes(s)


print("decr", aes_decrypt(ct, key).hex())


r = random.Random(5)
flips = []
for _ in range(200):
    k = r.randbytes(16)
    p = bytearray(r.randbytes(16))
    a = aes_encrypt(bytes(p), k)
    p[r.randrange(16)] ^= 1 << r.randrange(8)
    b = aes_encrypt(bytes(p), k)
    flips.append(sum(bin(x ^ y).count("1")
                     for x, y in zip(a, b)))
print(f"mean {sum(flips) / len(flips):.1f} bits"
      f" (min {min(flips)}, max {max(flips)})")
