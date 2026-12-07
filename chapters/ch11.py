"""Chapter 11: Elliptic-Curve Cryptography

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 11 (runs Chapters 1-10 first).
"""

# ── 11.1 Points on a Curve ────────


def curve_points(a, b, p):
    """All points on y^2 = x^3 + ax + b (mod p)"""
    squares = {}
    for y in range(p):
        squares.setdefault(y * y % p, []).append(y)
    pts = []
    for x in range(p):
        rhs = (x ** 3 + a * x + b) % p
        for y in squares.get(rhs, []):
            pts.append((x, y))
    return pts


pts = curve_points(0, 7, 97)
print(len(pts), "points")
print(pts[:4], "…")


# ── 11.2 Adding Points ────────


# the point at infinity
INF = None


def ec_add(P, Q, a, p):
    """Add two points on an elliptic curve"""
    if P is INF:
        return Q
    if Q is INF:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0:
        # P + (-P)
        return INF
    if P == Q:
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p)
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p)
    lam %= p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


P, Q = pts[0], pts[3]
R = ec_add(P, Q, 0, 97)
print(P, "+", Q, "=", R, R in pts)


# ── 11.3 How Many Times Was It Added? The Elliptic-Curve Discrete Logarithm ────────


def ec_mul(k, P, a, p):
    """Scalar multiple kP (repeated double-and-add)"""
    R = INF
    while k:
        if k & 1:
            R = ec_add(R, P, a, p)
        P = ec_add(P, P, a, p)
        k >>= 1
    return R


SECP_P = 2 ** 256 - 2 ** 32 - 977
SECP_A, SECP_B = 0, 7
SECP_G = (
    int("79BE667EF9DCBBAC55A06295CE870B07"
        "029BFCDB2DCE28D959F2815B16F81798", 16),
    int("483ADA7726A3C4655DA4FBFC0E1108A8"
        "FD17B448A68554199C47D08FFB10D4B8", 16))
SECP_N = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
             "BAAEDCE6AF48A03BBFD25E8CD0364141", 16)


def on_curve(P):
    x, y = P
    return (y * y - x ** 3 - SECP_B) % SECP_P == 0


def mul(k, P=SECP_G):
    return ec_mul(k, P, SECP_A, SECP_P)


print("G is on the curve:", on_curve(SECP_G))
print("nG is infinity:", mul(SECP_N) is INF)
print(f"x of 2G {mul(2)[0]:064x}"[:40], "…")


# ── 11.4 Elliptic-Curve Diffie–Hellman ────────


rng = random.Random(28)
a_sec = rng.randrange(1, SECP_N)
b_sec = rng.randrange(1, SECP_N)
A_pub, B_pub = mul(a_sec), mul(b_sec)
s1, s2 = mul(a_sec, B_pub), mul(b_sec, A_pub)
print(s1 == s2)
print(f"x of the shared point {s1[0]:x}"[:44], "…")


# ── 11.5 ECDSA: Elliptic-Curve Signatures ────────


def ecdsa_sign(msg, d, k):
    """ECDSA signature (k: per-signature secret)"""
    z = to_int(sha256(msg)) % SECP_N
    r = mul(k)[0] % SECP_N
    s = pow(k, -1, SECP_N) * (z + r * d) % SECP_N
    return r, s


def ecdsa_verify(msg, sig, Q):
    r, s = sig
    if not (1 <= r < SECP_N and 1 <= s < SECP_N):
        return False
    if Q is INF or not on_curve(Q):
        return False
    z = to_int(sha256(msg)) % SECP_N
    w = pow(s, -1, SECP_N)
    u1, u2 = z * w % SECP_N, r * w % SECP_N
    X = ec_add(mul(u1), mul(u2, Q), SECP_A, SECP_P)
    return X is not INF and X[0] % SECP_N == r


rng = random.Random(29)
SIGN_KEY = rng.randrange(1, SECP_N)
PUB = mul(SIGN_KEY)
sig = ecdsa_sign(b"firmware v3.55", SIGN_KEY,
                 rng.randrange(1, SECP_N))
print(ecdsa_verify(b"firmware v3.55", sig, PUB))
print(ecdsa_verify(b"firmware v9.99", sig, PUB))


# ── 11.6 Signing Twice with the Same Nonce ────────


# k is fixed
K_FIXED = rng.randrange(1, SECP_N)
m1, m2 = b"game A v1.00", b"system update 3.15"
r1, s1 = ecdsa_sign(m1, SIGN_KEY, K_FIXED)
r2, s2 = ecdsa_sign(m2, SIGN_KEY, K_FIXED)
print("same r:", r1 == r2)

# compute the private key from two public signatures
z1 = to_int(sha256(m1)) % SECP_N
z2 = to_int(sha256(m2)) % SECP_N
k = (z1 - z2) * pow(s1 - s2, -1, SECP_N) % SECP_N
d = (s1 * k - z1) * pow(r1, -1, SECP_N) % SECP_N
print("found the private key:", d == SIGN_KEY)

k_new = random.Random(30).randrange(1, SECP_N)
forged = ecdsa_sign(b"homebrew app", d, k_new)
print("forged software passes:",
      ecdsa_verify(b"homebrew app", forged, PUB))
