"""Chapter 9: Key Exchange

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 9 (runs Chapters 1-8 first).
"""

# ── 9.1 Making a Secret in Public ────────


p, g = 23, 5
# each one's secret
a, b = 6, 15
A, B = pow(g, a, p), pow(g, b, p)
print(f"Alice sends A = {A}, Bob sends B = {B}")
print(f"Alice computes {pow(B, a, p)}")
print(f"Bob computes   {pow(A, b, p)}")


def safe_prime(bits, rng):
    """A prime p = 2q + 1 (q also prime)"""
    while True:
        q = random_prime(bits - 1, rng)
        p = 2 * q + 1
        if is_probable_prime(p):
            return p


P_DH = safe_prime(256, random.Random(15))
Q_DH = (P_DH - 1) // 2          # the prime q
# 2 squared: an element of order q
G_DH = 4
r = random.Random(16)
a = r.randrange(2, Q_DH)
b = r.randrange(2, Q_DH)
A, B = pow(G_DH, a, P_DH), pow(G_DH, b, P_DH)
shared_a, shared_b = pow(B, a, P_DH), pow(A, b, P_DH)
print("p has", len(str(P_DH)), "digits")
print(shared_a == shared_b)
key = sha256(shared_a.to_bytes(32, "big"))[:16]
print("AES key", key.hex())


# ── 9.2 Eve's Problem: The Discrete Logarithm ────────


def bsgs(g, y, p, n):
    """Find x (0 <= x < n) with g^x = y (mod p)"""
    m = math.isqrt(n) + 1
    table, x = {}, 1
    # baby steps
    for j in range(m):
        table.setdefault(x, j)
        x = x * g % p
    # g^(-m)
    step = pow(g, -m, p)
    gamma = y
    # giant steps
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * step % p
    return None


p40 = random_prime(40, random.Random(17))
secret = random.Random(18).randrange(p40)
y = pow(5, secret, p40)
x = bsgs(5, y, p40, p40 - 1)
print(f"p has {p40.bit_length()} bits; found x with "
      f"5^x = y: {pow(5, x, p40) == y}")


# ── 9.3 The Small Subgroup Attack ────────


# small primes from PRIMES in Chapter 7
SMALL = []
prod = 1
for q in PRIMES[1:]:
    SMALL.append(q)
    prod *= q
    if prod > 2 ** 64:
        break

rng = random.Random(19)
# p - 1 = 2 * (product of small primes) * k
while True:
    k = rng.getrandbits(160)
    P_BAD = 2 * prod * k + 1
    if is_probable_prime(P_BAD):
        break
BOB_SECRET = random.Random(20).getrandbits(64)


def bob_reply(A):
    """Bob: MAC of shared value; A is unchecked"""
    s = pow(A, BOB_SECRET, P_BAD)
    k = sha256(s.to_bytes(32, "big"))
    return hmac_sha256(k, b"hello")


print(f"p has {P_BAD.bit_length()} bits")
print(f"p - 1 has {len(SMALL)} small prime factors"
      f" ({SMALL[0]} to {SMALL[-1]})")


rems = []
for r_ in SMALL:
    # make an element of order r_
    while True:
        h = pow(rng.randrange(2, P_BAD - 1),
                (P_BAD - 1) // r_, P_BAD)
        if h != 1:
            break
    # send h to Bob
    reply = bob_reply(h)
    # look for the t that matches the reply
    for t in range(r_):
        s = pow(h, t, P_BAD)
        k = sha256(s.to_bytes(32, "big"))
        if hmac_sha256(k, b"hello") == reply:
            rems.append(t)
            break

found = crt(rems, SMALL)
print(f"Bob's secret {BOB_SECRET}")
print(f"Eve's answer {found}")
print("match:", found == BOB_SECRET)


# ── 9.4 Defenses ────────


def valid_public(A, p):
    """Is A in the order-q subgroup (p = 2q + 1)?"""
    q = (p - 1) // 2
    return 1 < A < p - 1 and pow(A, q, p) == 1


print("real A     ", valid_public(A, P_DH))
print("p - 1      ", valid_public(P_DH - 1, P_DH))
print("1          ", valid_public(1, P_DH))
