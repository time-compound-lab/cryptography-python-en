"""Chapter 16: The Big Picture of Cryptography

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 16 (runs Chapters 1-15 first).
"""

# ── 16.2 Defining "Secure" ────────


def ind_cpa_game(encrypt, rounds, rng):
    """IND-CPA game: fraction guessed right"""
    # two identical blocks
    m0 = b"A" * 32
    # two different blocks
    m1 = b"A" * 16 + b"B" * 16
    wins = 0
    for _ in range(rounds):
        b = rng.getrandbits(1)
        bs = blocks(encrypt([m0, m1][b]))
        # attacker: if two adjacent blocks match, m0
        same = any(x == y for x, y in zip(bs, bs[1:]))
        guess = 0 if same else 1
        wins += guess == b
    return wins / rounds


key = random.Random(35).randbytes(16)
rng = random.Random(36)


def enc_ecb(m):
    return ecb_encrypt(m, key)


def enc_cbc(m):
    iv = rng.randbytes(16)
    # ciphertext including the IV
    return cbc_encrypt(m, key, iv)


for name, enc in [("ECB", enc_ecb), ("CBC", enc_cbc)]:
    rate = ind_cpa_game(enc, 200, rng)
    print(f"{name}  fraction right {rate:.2f}")
