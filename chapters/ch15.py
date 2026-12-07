"""Chapter 15: Zero-Knowledge Proofs

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 15 (runs Chapters 1-14 first).
"""

# ── 15.2 Schnorr Identification ────────


def add(P, Q):
    """Add two points on secp256k1"""
    return ec_add(P, Q, SECP_A, SECP_P)


def schnorr_round(x, X, rng, cheat=False):
    """One round of Schnorr identification; passed?"""
    # a Peggy who doesn't know x
    if cheat:
        guess_c = rng.randrange(SECP_N)
        s = rng.randrange(SECP_N)
        # guess the challenge, work R out backward
        neg = mul(SECP_N - guess_c, X)
        R = add(mul(s), neg)
    else:
        r = rng.randrange(1, SECP_N)
        R = mul(r)
    # Victor's challenge
    c = rng.randrange(SECP_N)
    if not cheat:
        s = (r + c * x) % SECP_N
    lhs = mul(s)
    rhs = add(R, mul(c, X))
    return lhs == rhs


rng = random.Random(34)
PEGGY_X = rng.randrange(1, SECP_N)
PEGGY_PUB = mul(PEGGY_X)
honest = sum(schnorr_round(PEGGY_X, PEGGY_PUB, rng)
             for _ in range(5))
liar = sum(schnorr_round(None, PEGGY_PUB, rng,
                        cheat=True)
           for _ in range(5))
print(f"honest Peggy: passed {honest} of 5")
print(f"doesn't know x: passed {liar} of 5")


# ── 15.3 Why Nothing Leaks ────────


def simulate(X, rng):
    """Fake a real-looking exchange without x"""
    c = rng.randrange(SECP_N)
    s = rng.randrange(SECP_N)
    # sG - cX
    R = add(mul(s), mul(SECP_N - c, X))
    return R, c, s


R, c, s_ = simulate(PEGGY_PUB, rng)
ok = mul(s_) == add(R, mul(c, PEGGY_PUB))
print("faked without x, still passes:", ok)


# ── 15.4 Answering Twice from the Same Commitment ────────


# reuse r
r = rng.randrange(1, SECP_N)
c1, c2 = rng.randrange(SECP_N), rng.randrange(SECP_N)
s1 = (r + c1 * PEGGY_X) % SECP_N
s2 = (r + c2 * PEGGY_X) % SECP_N
x = (s1 - s2) * pow(c1 - c2, -1, SECP_N) % SECP_N
print("extracted the secret x:", x == PEGGY_X)


# ── 15.5 Making the Challenge a Hash: Signatures ────────


def schnorr_sign(msg, x, rng):
    r = rng.randrange(1, SECP_N)
    R = mul(r)
    X = mul(x)
    c = to_int(sha256(point_bytes(R) + point_bytes(X)
                      + msg)) % SECP_N
    return R, (r + c * x) % SECP_N


def schnorr_verify(msg, sig, X):
    R, s = sig
    # as in ecdsa_verify (Ch. 11), check inputs first
    if R is INF or not on_curve(R):
        return False
    if X is INF or not on_curve(X):
        return False
    if not 0 < s < SECP_N:
        return False
    c = to_int(sha256(point_bytes(R) + point_bytes(X)
                      + msg)) % SECP_N
    return mul(s) == add(R, mul(c, X))


sig = schnorr_sign(b"send 1 btc to bob", PEGGY_X, rng)
for m in [b"send 1 btc to bob", b"send 9 btc to eve"]:
    print(m, schnorr_verify(m, sig, PEGGY_PUB))
