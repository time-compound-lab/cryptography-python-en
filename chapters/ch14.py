"""Chapter 14: Lattice Cryptography

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 14 (runs Chapters 1-13 first).
"""

# ── 14.2 Linear Systems with Errors: LWE ────────


def solve_mod(A, b, q):
    """Solve A s = b (mod q); A square"""
    n = len(A)
    M = [row[:] + [bi] for row, bi in zip(A, b)]
    for col in range(n):
        piv = next(r for r in range(col, n)
                   if M[r][col] % q)
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], -1, q)
        M[col] = [x * inv % q for x in M[col]]
        for r in range(n):
            if r != col and M[r][col]:
                f = M[r][col]
                M[r] = [(x - f * y) % q
                        for x, y in zip(M[r], M[col])]
    return [M[r][n] for r in range(n)]


def centered(x, q):
    """Map a number mod q into -q/2 .. q/2"""
    x %= q
    return x - q if x > q // 2 else x


rng = random.Random(32)
n, m, q = 8, 16, 101
A = [[rng.randrange(q) for _ in range(n)]
     for _ in range(m)]
s = [rng.choice([-1, 0, 1]) for _ in range(n)]
b0 = [sum(a * x for a, x in zip(row, s)) % q
      for row in A]
got = solve_mod(A[:n], b0[:n], q)
print("no error:", [centered(x, q) for x in got] == s)


e = [rng.choice([-1, 0, 1]) for _ in range(m)]
b = [(x + y) % q for x, y in zip(b0, e)]
got = solve_mod(A[:n], b[:n], q)
print("with error:", [centered(x, q) for x in got])
print("true s:    ", s)


# ── 14.3 LWE That Is Too Small Falls to Lattice Tools ────────


def dot(u, v):
    return sum(x * y for x, y in zip(u, v))


def gram_schmidt(B):
    """Split basis B into orthogonal Bs and mu"""
    n = len(B)
    Bs = []
    mu = [[0.0] * n for _ in range(n)]
    for i in range(n):
        v = [float(x) for x in B[i]]
        for j in range(i):
            c = dot(B[i], Bs[j]) / dot(Bs[j], Bs[j])
            mu[i][j] = c
            v = [x - c * y for x, y in zip(v, Bs[j])]
        Bs.append(v)
    return Bs, mu


def lll(B, delta=0.99):
    """LLL: make basis B shorter, more orthogonal"""
    B = [row[:] for row in B]
    Bs, mu = gram_schmidt(B)
    k = 1
    while k < len(B):
        # shorten (size reduction)
        for j in range(k - 1, -1, -1):
            c = round(mu[k][j])
            if c:
                B[k] = [x - c * y
                        for x, y in zip(B[k], B[j])]
                Bs, mu = gram_schmidt(B)
        lhs = dot(Bs[k], Bs[k])
        prev = dot(Bs[k - 1], Bs[k - 1])
        rhs = (delta - mu[k][k - 1] ** 2) * prev
        if lhs >= rhs:
            k += 1
        else:
            # swap
            B[k], B[k - 1] = B[k - 1], B[k]
            Bs, mu = gram_schmidt(B)
            k = max(k - 1, 1)
    return B


print(lll([[3, 1], [2, 2]]))


def lwe_lattice(A, b, q):
    """Basis where (s, e, 1) is a short vector"""
    n, m = len(A[0]), len(A)
    basis = []
    # each entry of s
    for j in range(n):
        row = [1 if t == j else 0 for t in range(n)]
        row += [(-A[i][j]) % q for i in range(m)]
        basis.append(row + [0])
    # for adding and subtracting multiples of q
    for i in range(m):
        row = [0] * n
        row += [q if t == i else 0 for t in range(m)]
        basis.append(row + [0])
    basis.append([0] * n + b + [1])  # b
    return basis


reduced = lll(lwe_lattice(A, b, q))
for v in reduced:
    # last entry is +1 or -1
    if abs(v[-1]) == 1:
        cand = [v[-1] * x for x in v[:n]]
        if cand == s:
            print("found the secret s:", cand)
            break


# ── 14.4 Building the Core of ML-KEM (K-PKE) ────────


KQ = 3329       # coefficient modulus
KN = 256        # number of coefficients
KK = 2          # matrix size


def pmul(a, b):
    """Multiply polynomials (x^256 = -1, mod KQ)"""
    c = [0] * (2 * KN)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                c[i + j] += x * y
    return [(c[i] - c[i + KN]) % KQ
            for i in range(KN)]


def padd(a, b):
    return [(x + y) % KQ for x, y in zip(a, b)]


def small(rng, eta):
    """Small poly, coefficients in -eta..eta"""
    def one():
        n2 = 2 * eta
        bits = [rng.getrandbits(1) for _ in range(n2)]
        return sum(bits[:eta]) - sum(bits[eta:])
    return [one() % KQ for _ in range(KN)]


def dot_poly(xs, ys):
    """Dot product of vectors of polynomials"""
    acc = [0] * KN
    for x, y in zip(xs, ys):
        acc = padd(acc, pmul(x, y))
    return acc


def kem_keygen(rng):
    A = [[[rng.randrange(KQ) for _ in range(KN)]
          for _ in range(KK)] for _ in range(KK)]
    s = [small(rng, 3) for _ in range(KK)]
    e = [small(rng, 3) for _ in range(KK)]
    t = [padd(dot_poly(A[i], s), e[i])
         for i in range(KK)]
    return (A, t), s


def kem_encrypt(pk, bits, rng):
    A, t = pk
    r = [small(rng, 3) for _ in range(KK)]
    e1 = [small(rng, 2) for _ in range(KK)]
    # transpose of A
    cols = [[A[j][i] for j in range(KK)]
            for i in range(KK)]
    u = [padd(dot_poly(cols[i], r), e1[i])
         for i in range(KK)]
    mu = [(KQ + 1) // 2 * bit for bit in bits]
    v = padd(padd(dot_poly(t, r), small(rng, 2)), mu)
    return u, v


def kem_decrypt(s, ct):
    u, v = ct
    su = dot_poly(s, u)
    w = [(x - y) % KQ for x, y in zip(v, su)]
    return [1 if KQ // 4 < x <= 3 * KQ // 4 else 0
            for x in w]


rng = random.Random(33)
pk, sk = kem_keygen(rng)

# the 256 bits Alice makes
secret = rng.randbytes(32)
bits = [(secret[i // 8] >> (i % 8)) & 1
        for i in range(KN)]
ct = kem_encrypt(pk, bits, rng)
got = kem_decrypt(sk, ct)
back = bytes(sum(got[8 * i + j] << j
                 for j in range(8))
             for i in range(32))
print("shared the same 256 bits:", back == secret)
print("shared key", sha256(secret).hex()[:32], "…")

# q = 3329 < 2^12, so each coefficient is 12 bits
size_t = KK * KN * 12 // 8
print(f"t is {size_t} bytes")
print(f"with A from a 32-byte seed,"
      f" public key {size_t + 32} bytes")


worst = 0
for trial in range(5):
    bits = [rng.getrandbits(1) for _ in range(KN)]
    u, v = kem_encrypt(pk, bits, rng)
    su = dot_poly(sk, u)
    w = [(x - y) % KQ for x, y in zip(v, su)]
    for x, bit in zip(w, bits):
        target = (KQ + 1) // 2 * bit
        err = abs(centered(x - target, KQ))
        worst = max(worst, err)
print(f"largest error {worst}, allowed {KQ // 4}")


# ct and bits from the key-sharing example above
u, v = ct
bad = (u, [(v[0] + 1) % KQ] + v[1:])
print("K-PKE, same bits:",
      kem_decrypt(sk, bad) == kem_decrypt(sk, ct))


def kem_bytes(ct):
    """Ciphertext as bytes, 2 bytes per coefficient"""
    u, v = ct
    return b"".join(x.to_bytes(2, "big")
                    for p in u + [v] for x in p)


def to_bits(m):
    return [(m[i // 8] >> (i % 8)) & 1
            for i in range(KN)]


def from_bits(bits):
    return bytes(sum(bits[8 * i + j] << j
                     for j in range(8))
                 for i in range(32))


def fo_encaps(pk, rng):
    m = rng.randbytes(32)
    # randomness from a hash of m: same m, same ct
    coins = random.Random(sha256(m))
    ct = kem_encrypt(pk, to_bits(m), coins)
    return ct, sha256(m + kem_bytes(ct))


def fo_decaps(pk, sk, z, ct):
    m = from_bits(kem_decrypt(sk, ct))
    coins = random.Random(sha256(m))
    if kem_encrypt(pk, to_bits(m), coins) == ct:
        return sha256(m + kem_bytes(ct))
    # implicit rejection: a key that looks random
    return sha256(z + kem_bytes(ct))


z = rng.randbytes(32)   # Bob's rejection seed
ct2, k_alice = fo_encaps(pk, rng)
k_bob = fo_decaps(pk, sk, z, ct2)
print("same key:", k_bob == k_alice)

u, v = ct2
bad = (u, [(v[0] + 1) % KQ] + v[1:])
k_bad = fo_decaps(pk, sk, z, bad)
print("tampered, same key:", k_bad == k_alice)
