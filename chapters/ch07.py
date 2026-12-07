"""Chapter 7: Hash Functions and MACs

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 7 (runs Chapters 1-6 first).
"""

# ── 7.2 Building SHA-256 ────────


def first_primes(n):
    ps, k = [], 2
    while len(ps) < n:
        if all(k % p for p in ps):
            ps.append(k)
        k += 1
    return ps


def icbrt(n):
    """Integer cube root (floor), by bisection"""
    lo, hi = 0, 1 << (n.bit_length() // 3 + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


PRIMES = first_primes(64)
# cube root of (p << 96) = cube root of p times 2^32;
# its low 32 bits are the first 32 fraction bits
K256 = [icbrt(p << 96) & 0xFFFFFFFF for p in PRIMES]
H256 = [math.isqrt(p << 64) & 0xFFFFFFFF
        for p in PRIMES[:8]]
print(f"{K256[0]:08x} {K256[63]:08x} {H256[0]:08x}")


M32 = 0xFFFFFFFF


def rotr(x, n):
    """Rotate 32 bits right by n"""
    return ((x >> n) | (x << (32 - n))) & M32


def expand(block):
    """64 bytes -> 64 words (message schedule)"""
    w = [int.from_bytes(block[i:i + 4], "big")
         for i in range(0, 64, 4)]
    for i in range(16, 64):
        x, y = w[i - 15], w[i - 2]
        s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
        s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)
        v = w[i - 16] + s0 + w[i - 7] + s1
        w.append(v & M32)
    return w


def compress(state, block):
    """SHA-256 compression: mix 64 bytes into state"""
    w = expand(block)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + s1 + ch + K256[i] + w[i]) & M32
        s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & M32
        h, g, f, e = g, f, e, (d + t1) & M32
        d, c, b, a = c, b, a, (t1 + t2) & M32
    new = [a, b, c, d, e, f, g, h]
    return [(x + y) & M32 for x, y in zip(state, new)]


def md_pad(n):
    """Padding for n bytes (80, 00..., length)"""
    zeros = b"\x00" * ((55 - n) % 64)
    bits = (8 * n).to_bytes(8, "big")
    return b"\x80" + zeros + bits


def sha256(data, state=None, done=0):
    """SHA-256. state and done are used in 7.4"""
    st = list(state or H256)
    msg = data + md_pad(done + len(data))
    for i in range(0, len(msg), 64):
        st = compress(st, msg[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in st)


import hashlib

for data in [b"", b"abc", b"x" * 1000]:
    mine = sha256(data).hex()
    ok = mine == hashlib.sha256(data).hexdigest()
    print(mine[:32], "…", ok)


# ── 7.3 The Birthday Attack ────────


def first_collision(bits, start=0):
    """First collision of a hash cut to bits bits"""
    seen = {}
    i = start
    while True:
        d = sha256(i.to_bytes(8, "big"))
        h = int.from_bytes(d, "big") >> (256 - bits)
        if h in seen:
            return seen[h], i, i - start + 1
        seen[h] = i
        i += 1


for bits in (16, 20, 24):
    a, b, tries = first_collision(bits)
    print(f"{bits} bits  collision at try {tries:5}"
          f"  (2^{bits // 2} = {2 ** (bits // 2):5})")


# ── 7.4 A Secret Prefix Does Not Make a MAC ────────


# known only to the server
MAC_KEY = b"k7#q-server-only"


def naive_mac(m):
    """A MAC you must not use: H(key || message)"""
    return sha256(MAC_KEY + m)


msg = b"user=alice&role=guest"
tag = naive_mac(msg)
print(msg, tag.hex()[:16], "…")


extra = b"&role=admin"
# the key length is known
done = len(MAC_KEY) + len(msg)
# the server's padding
glue = md_pad(done)
# what Eve sends
forged = msg + glue + extra

state = [int.from_bytes(tag[i:i + 4], "big")
         # tag = internal state
         for i in range(0, 32, 4)]
forged_tag = sha256(extra, state, done + len(glue))

print(forged_tag == naive_mac(forged))
print(forged.endswith(b"&role=admin"))


# ── 7.5 HMAC ────────


import hmac


def hmac_sha256(key, m):
    """HMAC-SHA256 (RFC 2104)"""
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\x00")
    inner = sha256(xor(key, b"\x36" * 64) + m)
    return sha256(xor(key, b"\x5c" * 64) + inner)


t = hmac_sha256(MAC_KEY, msg)
std = hmac.new(MAC_KEY, msg, hashlib.sha256).digest()
print(t.hex()[:32], "…", t == std)


# ── 7.6 Encrypt, Then MAC ────────


ENC_KEY = random.Random(11).randbytes(16)
TAG_KEY = random.Random(12).randbytes(32)


def seal(data, iv):
    ct = cbc_encrypt(data, ENC_KEY, iv)
    return ct + hmac_sha256(TAG_KEY, ct)


def etm_oracle(sealed):
    """A server that checks for tampering first"""
    ct, tag = sealed[:-32], sealed[-32:]
    good = hmac_sha256(TAG_KEY, ct)
    if not hmac.compare_digest(tag, good):
        # discard before looking at the padding
        return False
    cbc_decrypt(ct, ENC_KEY)
    return True


# COOKIE is the secret cookie from Chapter 6
sealed = seal(COOKIE, random.Random(13).randbytes(16))
ct, tag = sealed[:-32], sealed[-32:]
accepted = 0
# tamper with one byte of the ciphertext
for g in range(256):
    tampered = bytearray(ct)
    tampered[-BLOCK - 1] = g
    if bytes(tampered) == ct:
        continue
    if etm_oracle(bytes(tampered) + tag):
        accepted += 1
print(f"tampered versions accepted {accepted} / 255")


# ── 7.7 Building AES-GCM ────────


R128 = 0xE1 << 120


def gf128_mul(x, y):
    """Multiply in GF(2^128) (GCM bit order)"""
    z = 0
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= y
        # multiply y by x (right shift = times x)
        y = (y >> 1) ^ R128 if y & 1 else y >> 1
    return z


def ghash(h, aad, ct):
    """AAD and ciphertext, 16 bytes at a time, in h"""
    def blocks(d):
        d = d + bytes(-len(d) % 16)
        return [d[i:i + 16]
                for i in range(0, len(d), 16)]
    lens = (len(aad) * 8).to_bytes(8, "big") \
        + (len(ct) * 8).to_bytes(8, "big")
    y = 0
    for b in blocks(aad) + blocks(ct) + [lens]:
        y = gf128_mul(y ^ int.from_bytes(b, "big"), h)
    return y


def gcm_encrypt(key, iv, pt, aad=b""):
    """AES-GCM (12-byte iv); returns ct and tag"""
    assert len(iv) == 12
    h = aes_encrypt(bytes(16), key)
    h = int.from_bytes(h, "big")
    j0 = iv + (1).to_bytes(4, "big")
    ct = bytearray()
    for i in range(0, len(pt), 16):
        ctr = iv + (2 + i // 16).to_bytes(4, "big")
        ct += xor(pt[i:i + 16], aes_encrypt(ctr, key))
    s = int.from_bytes(aes_encrypt(j0, key), "big")
    tag = (ghash(h, aad, ct) ^ s).to_bytes(16, "big")
    return bytes(ct), tag


# Test Case 2 of the GCM spec behind SP 800-38D
ct, tag = gcm_encrypt(bytes(16), bytes(12), bytes(16))
print(ct.hex())
print(tag.hex())


# ── 7.8 Breaking AES-GCM by Reusing a Nonce ────────


def gcm_decrypt(key, iv, ct, tag, aad=b""):
    """If the tag is wrong, return None; no decrypt"""
    assert len(iv) == 12
    # a short tag is easier to forge
    if len(tag) != 16:
        return None
    h = aes_encrypt(bytes(16), key)
    h = int.from_bytes(h, "big")
    j0 = iv + (1).to_bytes(4, "big")
    s = int.from_bytes(aes_encrypt(j0, key), "big")
    good = (ghash(h, aad, ct) ^ s).to_bytes(16, "big")
    if not hmac.compare_digest(tag, good):
        return None
    pt = bytearray()
    for i in range(0, len(ct), 16):
        ctr = iv + (2 + i // 16).to_bytes(4, "big")
        pt += xor(ct[i:i + 16], aes_encrypt(ctr, key))
    return bytes(pt)


GCM_KEY = random.Random(21).randbytes(16)
iv = random.Random(22).randbytes(12)
p1 = b"pay 0100 to bob."
p2 = b"pay 0250 to amy."
# the same iv used twice with the same key
c1, t1 = gcm_encrypt(GCM_KEY, iv, p1)
c2, t2 = gcm_encrypt(GCM_KEY, iv, p2)
print(xor(c1, c2) == xor(p1, p2))


def gf128_pow(x, e):
    """x to the power e in GF(2^128)"""
    # this field's 1 (top bit: bits are reversed)
    r = 1 << 127
    while e:
        if e & 1:
            r = gf128_mul(r, x)
        x = gf128_mul(x, x)
        e >>= 1
    return r


def num(b):
    """16 bytes as a 128-bit number"""
    return int.from_bytes(b, "big")


# get h^2 from t1 ^ t2 = (c1 ^ c2) * h^2
d = num(xor(c1, c2))
inv = gf128_pow(d, 2**128 - 2)
h2 = gf128_mul(num(xor(t1, t2)), inv)
# in a field of 2^128 elements, sqrt = power 2^127
h = gf128_pow(h2, 2**127)
real = num(aes_encrypt(bytes(16), GCM_KEY))
print("recovered auth key h:", h == real)


# the remaining mask s = E(j0) comes from message 1
s = num(t1) ^ ghash(h, b"", c1)
# knowing p1, alter it to say anything we like
fake = b"pay 9999 to eve."
c3 = xor(c1, xor(p1, fake))
t3 = (ghash(h, b"", c3) ^ s).to_bytes(16, "big")
print(gcm_decrypt(GCM_KEY, iv, c3, t3))
