"""Chapter 4: How a Block Cipher Is Built

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 4 (runs Chapters 1-3 first).
"""

# ── 4.2 Building a Small Block Cipher ────────


SBOX = [0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8,
        0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7]
SBOX_INV = [SBOX.index(v) for v in range(16)]


def sub(x, box=SBOX):
    """Substitute 16 bits, 4 bits at a time"""
    out = 0
    for i in range(4):
        shift = 12 - 4 * i
        out |= box[(x >> shift) & 0xF] << shift
    return out


def perm(x):
    """Permute bits: transpose the 4x4 grid of bits"""
    out = 0
    for i in range(16):
        bit = (x >> (15 - i)) & 1
        j = (i % 4) * 4 + i // 4
        out |= bit << (15 - j)
    return out


def spn_encrypt(p, keys, rounds=4):
    """16-bit block cipher (keys: 5 round keys)"""
    x = p
    for r in range(rounds - 1):
        x = perm(sub(x ^ keys[r]))
    # no permutation in the last round
    x = sub(x ^ keys[rounds - 1])
    return x ^ keys[rounds]


rng = random.Random(1)
KEYS = [rng.getrandbits(16) for _ in range(5)]
p = 0x1234
c = spn_encrypt(p, KEYS)
print(f"plaintext {p:04x} -> ciphertext {c:04x}")


def avalanche(rounds, trials=2000):
    """Average bits changed when 1 input bit flips"""
    r = random.Random(2)
    total = 0
    for _ in range(trials):
        keys = [r.getrandbits(16) for _ in range(5)]
        p = r.getrandbits(16)
        q = p ^ (1 << r.randrange(16))
        a = spn_encrypt(p, keys, rounds)
        b = spn_encrypt(q, keys, rounds)
        total += bin(a ^ b).count("1")
    return total / trials


for rounds in range(1, 5):
    bits = avalanche(rounds)
    print(f"rounds {rounds}  bits changed {bits:.2f}")


# ── 4.3 How Differences Travel ────────


def ddt(box):
    """Difference table: T[dx][dy] = pair count"""
    T = [[0] * 16 for _ in range(16)]
    for x in range(16):
        for dx in range(16):
            dy = box[x] ^ box[x ^ dx]
            T[dx][dy] += 1
    return T


T = ddt(SBOX)
head = " ".join(f"{d:x}" for d in range(16))
print("Δx\\Δy " + head)
for dx in (0x2, 0x4, 0xB):
    row = " ".join(f"{n:x}" if n else "."
                   for n in T[dx])
    print(f"  {dx:x}    {row}")


def before_last(p, keys):
    """Value just before the round-4 S-boxes"""
    x = p
    for r in range(3):
        x = perm(sub(x ^ keys[r]))
    return x ^ keys[3]


r = random.Random(3)
hits = Counter()
N = 20000
for _ in range(N):
    keys = [r.getrandbits(16) for _ in range(5)]
    p = r.getrandbits(16)
    q = p ^ 0x0B00
    d = before_last(p, keys) ^ before_last(q, keys)
    hits[d] += 1
for d, n in hits.most_common(3):
    print(f"diff {d:04x}  {n:5} times  {n / N:.2%}")
print(f"theory 27/1024 = {27 / 1024:.2%}")


# ── 4.4 Pulling Out the Last Round Key ────────


pairs = []
for _ in range(5000):
    p = rng.getrandbits(16)
    pairs.append((spn_encrypt(p, KEYS),
                  spn_encrypt(p ^ 0x0B00, KEYS)))


def nib(x, i):
    """The i-th 4 bits of 16 (0-3 from the left)"""
    return (x >> (12 - 4 * i)) & 0xF


votes = Counter()
for c1, c2 in pairs:
    # difference in S-box 1 or 3 -> discard
    if (c1 ^ c2) & 0xF0F0:
        continue
    for k1 in range(16):
        for k3 in range(16):
            d1 = (SBOX_INV[nib(c1, 1) ^ k1]
                  ^ SBOX_INV[nib(c2, 1) ^ k1])
            d3 = (SBOX_INV[nib(c1, 3) ^ k3]
                  ^ SBOX_INV[nib(c2, 3) ^ k3])
            if d1 == 6 and d3 == 6:
                votes[(k1, k3)] += 1

for (k1, k3), n in votes.most_common(3):
    print(f"key guess ?{k1:x}?{k3:x}  {n:3} votes")
print(f"true last key {KEYS[4]:04x}")
