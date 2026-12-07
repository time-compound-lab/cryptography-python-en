"""Chapter 12: Signatures and Certificates

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 12 (runs Chapters 1-11 first).
"""

# ── 12.1 Deriving the Signature Nonce Deterministically ────────


def point_bytes(P):
    """An elliptic-curve point as 64 bytes (x, y)"""
    x, y = P
    return x.to_bytes(32, "big") + \
        y.to_bytes(32, "big")


def sign(msg, d):
    """ECDSA; k from the private key and message"""
    secret = d.to_bytes(32, "big")
    # hmac_sha256: 7.5, to_int: 10.2
    k = to_int(hmac_sha256(secret, msg))
    # ecdsa_sign: 11.5, SECP_N: 11.3
    return ecdsa_sign(msg, d, k % (SECP_N - 1) + 1)


def keypair(rng):
    d = rng.randrange(1, SECP_N)
    return d, mul(d)   # mul: 11.3


# ── 12.2 Certificates ────────


def cert_body(name, pub):
    return name.encode() + b"|" + point_bytes(pub)


def make_cert(name, pub, ca_key):
    """Certificate: name + public key, CA-signed"""
    sig = sign(cert_body(name, pub), ca_key)
    return {"name": name, "pub": pub, "sig": sig}


def check_cert(cert, ca_pub):
    body = cert_body(cert["name"], cert["pub"])
    return ecdsa_verify(body, cert["sig"], ca_pub)


rng = random.Random(31)
# the certificate authority
CA_KEY, CA_PUB = keypair(rng)
# the bank's server
BANK_KEY, BANK_PUB = keypair(rng)
BANK = "bank.example"
BANK_CERT = make_cert(BANK, BANK_PUB, CA_KEY)
print(check_cert(BANK_CERT, CA_PUB))

fake = dict(BANK_CERT, name="evil.example")
print(check_cert(fake, CA_PUB))


# ── 12.3 The Handshake: Signing the Key Exchange ────────


def server_hello(X, cert, key, rng):
    """Server: return Y, cert, and transcript sig"""
    if X is INF or not on_curve(X):
        raise ValueError("bad client point")
    y = rng.randrange(1, SECP_N)
    Y = mul(y)
    transcript = point_bytes(X) + point_bytes(Y)
    return y, Y, cert, sign(transcript, key)


def client_finish(x, X, Y, cert, sig, name):
    """Browser: check cert and sig, then make key"""
    if Y is INF or not on_curve(Y):
        raise ValueError("bad server point")
    if cert["name"] != name:
        raise ValueError("wrong name on certificate")
    if not check_cert(cert, CA_PUB):
        raise ValueError("bad certificate signature")
    transcript = point_bytes(X) + point_bytes(Y)
    if not ecdsa_verify(transcript, sig, cert["pub"]):
        raise ValueError("bad transcript signature")
    return sha256(point_bytes(mul(x, Y)))[:16]


x = rng.randrange(1, SECP_N)
X = mul(x)
y, Y, cert, sig = server_hello(X, BANK_CERT,
                               BANK_KEY, rng)
k_client = client_finish(x, X, Y, cert, sig, BANK)
k_server = sha256(point_bytes(mul(y, X)))[:16]
print("same key:", k_client == k_server)


# ── 12.4 Can Eve Get In? ────────


eve_e = rng.randrange(1, SECP_N)
EVE_Y = mul(eve_e)
EVE_KEY, EVE_PUB = keypair(rng)
t_eve = point_bytes(X) + point_bytes(EVE_Y)
eve_sig = sign(t_eve, EVE_KEY)
eve_cert = make_cert(BANK, EVE_PUB, EVE_KEY)

attempts = [
    # 1. swap Y; keep the bank's signature unchanged
    ("swap Y only ", EVE_Y, BANK_CERT, sig),
    # 2. re-sign with her own key; bank's certificate
    ("re-sign     ", EVE_Y, BANK_CERT, eve_sig),
    # 3. make her own certificate herself
    ("fake cert   ", EVE_Y, eve_cert, eve_sig),
]
for label, Y2, cert2, sig2 in attempts:
    try:
        client_finish(x, X, Y2, cert2, sig2, BANK)
        print(label, "got through")
    except ValueError as err:
        print(label, "-> caught")
        print("  reason:", err)
