"""Code for Introduction to Cryptography (Chapters 1-16, in book order).

Run: python3 crypto.py (standard library only; about 20 seconds)
Prints the same results as the book, in book order.
"""


# ==================================================
# Chapter 1: What Is a Cipher?
# ==================================================

# ── 1.1 Plaintext, Key, Ciphertext ────────


import string

# "abc...z"
ALPHA = string.ascii_lowercase


def caesar(text, k):
    """Caesar cipher: shift letters by k"""
    out = []
    for c in text:
        if c in ALPHA:
            i = (ALPHA.index(c) + k) % 26
            out.append(ALPHA[i])
        else:
            out.append(c)
    return "".join(out)


c = caesar("attack at dawn", 3)
print(c)
print(caesar(c, -3))


# ── 1.2 Trying Every Key ────────


PLAIN = (
    "the enemy knows the system. this was the "
    "advice of auguste kerckhoffs, and it is "
    "still the first rule of cryptography. a "
    "cipher must stay secure even when the "
    "attacker knows exactly how it works. only "
    "the key may be secret. if the safety of a "
    "message depends on hiding the method, then "
    "one careless engineer or one stolen laptop "
    "is enough to break it forever. a good key, "
    "on the other hand, can be replaced in a "
    "minute. for this reason modern ciphers are "
    "published, studied and attacked in public "
    "for many years before anyone trusts them. "
    "the ciphers in the first part of this book "
    "fail that test, and we will see exactly why. "
    "they hide the letters but not the patterns "
    "of the language, and the patterns are where "
    "the attack begins.")

# How often each letter appears in English text (%)
EN_FREQ = dict(zip(ALPHA, [
    8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0,
    0.15, 0.77, 4.0, 2.4, 6.7, 7.5, 1.9, 0.095, 6.0,
    6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]))


from collections import Counter


def chi2(text):
    """Distance from English (small = English-like)"""
    letters = [c for c in text if c in ALPHA]
    n, count = len(letters), Counter(letters)
    total = 0.0
    for c in ALPHA:
        expect = n * EN_FREQ[c] / 100
        total += (count[c] - expect) ** 2 / expect
    return total


secret = caesar(PLAIN, 11)
print(secret[:32])
ranked = sorted((chi2(caesar(secret, -k)), k)
                for k in range(26))
for val, k in ranked[:3]:
    head = caesar(secret, -k)[:15]
    print(f"key {k:2}  chi2 {val:7.1f}  {head}")


# ── 1.3 More Keys: The Substitution Cipher ────────


import math
import random


def make_key(rng):
    """Substitution key: a shuffled alphabet"""
    perm = list(ALPHA)
    rng.shuffle(perm)
    return dict(zip(ALPHA, perm))


def subst(text, key):
    """Replace each letter using the table key"""
    return "".join(key.get(c, c) for c in text)


KEY = make_key(random.Random(1))
SECRET = subst(PLAIN, KEY)
print(SECRET[:44])
print(f"keys {math.factorial(26):,}")


# ── 1.4 Breaking It with Frequency Analysis ────────


EN_ORDER = "etaoinshrdlcumwfgypbvkjxqz"


def freq_guess(ct):
    """Match letters to English by frequency rank"""
    count = Counter(c for c in ct if c in ALPHA)
    order = [c for c, _ in count.most_common()]
    order += [c for c in ALPHA if c not in count]
    return dict(zip(order, EN_ORDER))


def accuracy(guess):
    """Fraction of characters that match"""
    text = subst(SECRET, guess)
    same = sum(a == b for a, b in zip(text, PLAIN))
    return same / len(PLAIN)


guess = freq_guess(SECRET)
print(subst(SECRET, guess)[:44])
print(f"correct {accuracy(guess):.0%}")


WORDS = set("""the of and to a in is it that for was
on are as with be at by this have from or one had
not but what all were when we there can an your
which their if do will each about how up out them
then many some so these would other into has more
two time could no make than first been its who now
only way may after just where most know get through
back much before good new our any same right also
because even well such here take why again""".split())


def score(text):
    """Number of words that are in the word list"""
    return sum(w.strip(".,") in WORDS
               for w in text.split())


def climb(ct, start, rng, steps=4000):
    """Hill climbing: swap letters to raise score"""
    key = dict(start)
    best = score(subst(ct, key))
    for _ in range(steps):
        # two plaintext letters
        a, b = rng.sample(ALPHA, 2)
        inv = {v: k for k, v in key.items()}
        trial = dict(key)
        trial[inv[a]], trial[inv[b]] = b, a
        s = score(subst(ct, trial))
        if s >= best:
            key, best = trial, s
    return key, best


for seed in range(1, 5):
    rng = random.Random(seed)
    key, best = climb(SECRET, guess, rng)
    print(f"seed {seed}  score {best:3}  correct "
          f"{accuracy(key):.0%}")


runs = [climb(SECRET, guess, random.Random(s))
        for s in range(1, 5)]
best_key = max(runs, key=lambda r: r[1])[0]
text = subst(SECRET, best_key)
for i in range(0, 132, 44):
    print(text[i:i + 44])


# ==================================================
# Chapter 2: The Vigenère Cipher and Enigma
# ==================================================

# ── 2.1 A Different Shift for Each Key Letter ────────


def vigenere(text, key, sign=1):
    """Vigenère cipher (sign=-1 decrypts)"""
    out, i = [], 0
    for c in text:
        if c in ALPHA:
            k = ALPHA.index(key[i % len(key)])
            out.append(caesar(c, sign * k))
            # advance the key only on letters
            i += 1
        else:
            out.append(c)
    return "".join(out)


V_SECRET = vigenere(PLAIN, "cipher")
print(V_SECRET[:44])
print(vigenere(V_SECRET, "cipher", -1)[:44])


# ── 2.2 Finding the Key Length with the Index of Coincidence ────────


def letters(text):
    """Keep only the letters"""
    return "".join(c for c in text if c in ALPHA)


def ic(s):
    """Index of coincidence: P(two picks match)"""
    n = len(s)
    count = Counter(s)
    same = sum(m * (m - 1) for m in count.values())
    return same / (n * (n - 1))


def columns(s, L):
    """L columns, each taking every L-th letter"""
    return [s[i::L] for i in range(L)]


for label, t in [("English plaintext", PLAIN),
                 ("substitution     ", SECRET),
                 ("Vigenère         ", V_SECRET)]:
    print(label, f"{ic(letters(t)):.3f}")


v = letters(V_SECRET)
for L in range(1, 11):
    avg = sum(ic(col) for col in columns(v, L)) / L
    bar = "#" * round(avg * 250)
    print(f"L={L:2}  {avg:.3f}  {bar}")


# ── 2.3 Solving a Caesar Cipher in Each Column ────────


def crack_vigenere(ct, L):
    """Find the key, given its length L"""
    key = ""
    for col in columns(letters(ct), L):
        k = min(range(26),
                key=lambda k: chi2(caesar(col, -k)))
        key += ALPHA[k]
    return key


found = crack_vigenere(V_SECRET, 6)
print("key:", found)
plain = vigenere(V_SECRET, found, -1)
print(plain[:44])
print(plain[44:88])


# ── 2.4 What If the Key Is Longer? ────────


rng = random.Random(7)
long_key = "".join(make_key(rng).values())
V_LONG = vigenere(PLAIN, long_key)
v2 = letters(V_LONG)
for L in (6, 13, 26):
    avg = sum(ic(col) for col in columns(v2, L)) / L
    print(f"L={L:2}  {avg:.3f}")


# ── 2.5 Lengthening the Key by Machine: Enigma ────────


# "ABC...Z"
UPPER = string.ascii_uppercase
# wiring, and notch position
ROTORS = {
    "I":   ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
    "II":  ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
}
REFLECTOR_B = "YRUHQSLDPXNGOKMIEBFZCWVJAT"

def through(x, wiring, p, back=False):
    """Pass current from contact x via rotor at p"""
    # contact on the rotor
    c = (x + p) % 26
    if back:
        return (wiring.index(UPPER[c]) - p) % 26
    return (UPPER.index(wiring[c]) - p) % 26

def press(x, rotors, pos):
    """Contacts the current visits for key x"""
    path = [x]
    # right -> middle -> left
    for i in (2, 1, 0):
        x = through(path[-1], rotors[i], pos[i])
        path.append(x)
    path.append(UPPER.index(REFLECTOR_B[path[-1]]))
    # back: left -> middle -> right
    for i in (0, 1, 2):
        x = through(path[-1], rotors[i], pos[i], True)
        path.append(x)
    return path


def step(pos, notch):
    """Turn the rotors just before a key press"""
    left, mid, right = pos
    # double step
    if mid == notch[1]:
        left, mid = left + 1, mid + 1
    elif right == notch[2]:
        mid += 1
    return [left % 26, mid % 26, (right + 1) % 26]

def enigma(text, order=("I", "II", "III"),
           start="AAA"):
    rotors = [ROTORS[r][0] for r in order]
    notch = [UPPER.index(ROTORS[r][1]) for r in order]
    pos = [UPPER.index(c) for c in start]
    out = []
    for ch in text:
        pos = step(pos, notch)
        path = press(UPPER.index(ch), rotors, pos)
        out.append(UPPER[path[-1]])
    return "".join(out)

print(enigma("AAAAA"))
CT_E = enigma("ANGRIFFUMZEHNUHR", start="QEV")
print(CT_E, enigma(CT_E, start="QEV"))


# ── 2.6 The Reflector's Weakness and Turing's Attack ────────


MSG = "KEINEBESONDERENEREIGNISSEWETTERBERICHTFOLGT"
CT_W = enigma(MSG, start="QEV")
crib = "WETTERBERICHT"
spots = range(len(CT_W) - len(crib) + 1)
ok = [i for i in spots
      if all(c != q for c, q in zip(CT_W[i:], crib))]
print(len(spots), "places ->", len(ok), "left")
print("ruled out", [i for i in spots if i not in ok])
print("true place", MSG.index(crib))


# ==================================================
# Chapter 3: A Perfectly Secure Cipher
# ==================================================

# ── 3.1 Thinking in Bits, Not Letters ────────


def xor(a, b):
    """XOR byte strings a and b, byte by byte"""
    return bytes(x ^ y for x, y in zip(a, b))


m = "HI".encode()
k = bytes([0b10101010, 0b11110000])
c = xor(m, k)
for name, v in [("plain ", m), ("key   ", k),
                ("cipher", c), ("decr  ", xor(c, k))]:
    bits = " ".join(f"{b:08b}" for b in v)
    print(name, bits)


# ── 3.2 The One-Time Pad ────────


import secrets

MSG1 = b"meet me at the north gate at nine tonight"
MSG2 = b"the shipment arrives at the harbor monday"
MSG3 = b"nothing to report, everything is quiet ok"
msg = MSG1
# a random key
otp_key = secrets.token_bytes(len(msg))
ct = xor(msg, otp_key)
print(len(msg), "bytes")
print(xor(ct, otp_key).decode())


# ── 3.3 Why It Cannot Be Broken ────────


for g in [MSG1, MSG2, MSG3]:
    # the key that gives this plaintext
    fake_key = xor(ct, g)
    print(xor(ct, fake_key).decode())


# ── 3.4 Using the Key Twice ────────


m1, m2 = MSG1, MSG2
# one key...
key = random.Random(3).randbytes(len(m1))
# ...used twice
c1 = xor(m1, key)
c2 = xor(m2, key)

# m1 xor m2 (the key cancels)
both = xor(c1, c2)
crib = b" the "
readable = set(b"abcdefghijklmnopqrstuvwxyz ")
for i in range(len(both) - len(crib) + 1):
    frag = xor(both[i:i + len(crib)], crib)
    if all(ch in readable for ch in frag):
        print(i, frag.decode())


# ── 3.5 Making a Long Key from a Short One ────────


server = random.Random(2026)
tokens = [server.getrandbits(32) for _ in range(624)]
# Eve can't see this
secret_key = server.getrandbits(128)


def untemper(y):
    """Undo Mersenne Twister tempering"""
    y ^= y >> 18
    y ^= (y << 15) & 0xEFC60000
    x = y
    # undo the XOR with a left shift by 7
    for _ in range(4):
        x = y ^ ((x << 7) & 0x9D2C5680)
    y = x & 0xFFFFFFFF
    x = y
    # undo y ^= y >> 11
    for _ in range(2):
        x = y ^ (x >> 11)
    return x & 0xFFFFFFFF


state = [untemper(t) for t in tokens]
clone = random.Random()
clone.setstate((3, tuple(state + [624]), None))
guess = clone.getrandbits(128)
print(f"secret key   {secret_key:032x}")
print(f"Eve's guess  {guess:032x}")
print("match:", guess == secret_key)


# ==================================================
# Chapter 4: How a Block Cipher Is Built
# ==================================================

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


# ── 4.4 Recovering the Last Round Key ────────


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


# ==================================================
# Chapter 5: Building AES
# ==================================================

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


# ==================================================
# Chapter 6: Modes of Operation
# ==================================================

# ── 6.1 Filling the Gap: Padding ────────


BLOCK = 16


def pad(data):
    """PKCS #7: add n copies of n"""
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def unpad(data):
    """Strip padding; ValueError if malformed"""
    if not data or len(data) % BLOCK:
        raise ValueError("bad length")
    n = data[-1]
    tail = data[-n:]
    ok = 1 <= n <= BLOCK and tail == bytes([n] * n)
    if not ok:
        raise ValueError("bad padding")
    return data[:-n]


print(pad(b"hello").hex(" "))
print(unpad(pad(b"hello")))


# ── 6.2 Just Line Them Up: ECB ────────


def blocks(data):
    return [data[i:i + BLOCK]
            for i in range(0, len(data), BLOCK)]


def ecb_encrypt(data, key):
    return b"".join(aes_encrypt(b, key)
                    for b in blocks(pad(data)))


W, H = 128, 96


def padlock():
    """A padlock (1 byte per pixel, 128 x 96)"""
    img = bytearray([240] * (W * H))
    for y in range(H):
        for x in range(W):
            dx, dy = x - 64, y - 42
            dist = (dx * dx + dy * dy) ** 0.5
            ring = 18 <= dist <= 28
            if ring and y <= 46:
                # shackle
                img[y * W + x] = 120
            if 32 <= x < 96 and 46 <= y < 88:
                # body
                img[y * W + x] = 40
            round_part = dx * dx + (y - 62) ** 2 <= 49
            slot = abs(dx) <= 3 and 62 <= y <= 78
            hole = round_part or slot
            if hole:
                # keyhole
                img[y * W + x] = 240
    return bytes(img)


PICTURE = padlock()
IMG_KEY = random.Random(6).randbytes(16)
ecb = ecb_encrypt(PICTURE, IMG_KEY)
plain_kinds = len(set(blocks(PICTURE)))
N_BLOCKS = len(PICTURE) // BLOCK
ecb_kinds = len(set(blocks(ecb)[:N_BLOCKS]))
print(f"blocks {N_BLOCKS}")
print(f"distinct plaintext blocks  {plain_kinds}")
print(f"distinct ECB blocks        {ecb_kinds}")


# ── 6.3 Mixing In the Previous Block: CBC ────────


def cbc_encrypt(data, key, iv):
    out, prev = [iv], iv
    for b in blocks(pad(data)):
        prev = aes_encrypt(xor(b, prev), key)
        out.append(prev)
    # put the IV in front
    return b"".join(out)


def cbc_decrypt(ct, key):
    if len(ct) < 2 * BLOCK or len(ct) % BLOCK:
        raise ValueError("bad ciphertext length")
    bs = blocks(ct)
    out = [xor(aes_decrypt(c, key), prev)
           for prev, c in zip(bs, bs[1:])]
    return unpad(b"".join(out))


iv = random.Random(7).randbytes(16)
cbc = cbc_encrypt(PICTURE, IMG_KEY, iv)
cbc_kinds = len(set(blocks(cbc)[1:N_BLOCKS + 1]))
print(f"distinct CBC blocks        {cbc_kinds}")
print(cbc_decrypt(cbc, IMG_KEY) == PICTURE)


# ── 6.4 Making a Key Stream: CTR ────────


def ctr_xor(data, key, nonce):
    """CTR mode (8-byte nonce)"""
    assert len(nonce) == 8
    out = bytearray()
    for i in range(0, len(data), BLOCK):
        n = (i // BLOCK).to_bytes(8, "big")
        stream = aes_encrypt(nonce + n, key)
        out += xor(data[i:i + BLOCK], stream)
    return bytes(out)


nonce = random.Random(8).randbytes(8)
ct = ctr_xor(b"attack at dawn", IMG_KEY, nonce)
print(ct.hex(), ctr_xor(ct, IMG_KEY, nonce))


# ── 6.5 The Padding Oracle Attack ────────


SERVER_KEY = random.Random(9).randbytes(16)
COOKIE = b"user=alice; role=admin; token=7f3a9c"
iv = random.Random(10).randbytes(16)
CAPTURED = cbc_encrypt(COOKIE, SERVER_KEY, iv)


def oracle(ct):
    """Server: says only whether padding is OK"""
    try:
        cbc_decrypt(ct, SERVER_KEY)
        return True
    except ValueError:
        return False


print("intercepted", len(CAPTURED), "bytes")
print(oracle(CAPTURED))


def recover_block(prev, c):
    """Recover block c's plaintext via the oracle"""
    # intermediate value d (from the end)
    mid = [0] * BLOCK
    for pos in range(BLOCK - 1, -1, -1):
        # the padding we want
        n = BLOCK - pos
        for g in range(256):
            f = bytearray(BLOCK)
            for j in range(pos + 1, BLOCK):
                # set the tail to n
                f[j] = mid[j] ^ n
            f[pos] = g
            if not oracle(bytes(f) + c):
                continue
            # rule out an accidental 02 02
            if pos == BLOCK - 1:
                f[pos - 1] ^= 1
                if not oracle(bytes(f) + c):
                    continue
            mid[pos] = g ^ n
            break
    return xor(bytes(mid), prev)


bs = blocks(CAPTURED)
found = b"".join(recover_block(p, c)
                 for p, c in zip(bs, bs[1:]))
print(unpad(found))


# ==================================================
# Chapter 7: Hash Functions and MACs
# ==================================================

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


# ==================================================
# Chapter 8: The World of Remainders
# ==================================================

# ── 8.2 The Euclidean Algorithm and Inverses ────────


def egcd(a, b):
    """(g, x, y): g = gcd(a, b) = a*x + b*y"""
    x0, y0, x1, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def modinv(a, n):
    """Inverse of a modulo n"""
    g, x, _ = egcd(a, n)
    if g != 1:
        raise ValueError(f"{a} and {n} not coprime")
    return x % n


print(egcd(240, 46))
print(modinv(17, 3120), 17 * modinv(17, 3120) % 3120)
# Since Python 3.8, pow works too
print(pow(17, -1, 3120))


# ── 8.3 Fast Big Powers ────────


def power(a, e, n):
    """a^e mod n (square-and-multiply)"""
    result = 1
    a %= n
    while e:
        # multiply in if this bit is 1
        if e & 1:
            result = result * a % n
        # a, a^2, a^4, a^8, ...
        a = a * a % n
        e >>= 1
    return result


# a 39-digit prime
n = 2 ** 127 - 1
# a 101-digit exponent
e = 10 ** 100
print(power(3, e, n) == pow(3, e, n))
print(f"about {2 * e.bit_length()} multiplications")


# ── 8.4 Fermat's Little Theorem and Euler's Theorem ────────


p = 23
for a in [2, 5, 7, 22]:
    print(f"{a}^{p - 1} mod {p} = {pow(a, p - 1, p)}")


def phi(n):
    """Euler's totient (counts; for small n)"""
    return sum(1 for a in range(1, n + 1)
               if math.gcd(a, n) == 1)


n = 61 * 53
print(phi(n), (61 - 1) * (53 - 1))
print(pow(42, phi(n), n))


# ── 8.5 The Chinese Remainder Theorem ────────


def crt(rems, mods):
    """Chinese remainder theorem: x with rems"""
    N = math.prod(mods)
    x = 0
    for r, m in zip(rems, mods):
        Mi = N // m
        x += r * Mi * modinv(Mi, m)
    return x % N


print(crt([2, 3, 2], [3, 5, 7]))


# ── 8.6 The Order of an Element and Generators ────────


def order(g, p):
    """Order of g: smallest k with g^k = 1 (mod p)"""
    k, x = 1, g % p
    while x != 1:
        x = x * g % p
        k += 1
    return k


p = 23
for g in [2, 3, 5, 22]:
    k = order(g, p)
    seq = [pow(g, i, p) for i in range(1, k + 1)]
    shown = " ".join(map(str, seq))
    if k == p - 1:
        shown = "visits all of 1-22"
    print(f"g={g:2}  order {k:2}  {shown}")


# ── 8.7 Making Primes ────────


def is_probable_prime(n, rounds=40, rng=None):
    """Miller-Rabin (error at most 4^-rounds)"""
    if n < 2:
        return False
    # divide by the small primes from Chapter 7
    for p in PRIMES[:20]:
        if n % p == 0:
            return n == p
    rng = rng or random.Random(0)
    d, s = n - 1, 0
    # split n - 1 = 2^s * d
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            # finished without break: surely composite
            return False
    # probably prime
    return True


def random_prime(bits, rng):
    """Make a (probable) prime of bits bits"""
    while True:
        # the top bit
        top = 1 << (bits - 1)
        n = rng.getrandbits(bits) | top | 1
        if is_probable_prime(n):
            return n


print(is_probable_prime(2 ** 127 - 1))
print(is_probable_prime(561))
p512 = random_prime(512, random.Random(14))
print(len(str(p512)), "digits", str(p512)[:30], "…")


# ==================================================
# Chapter 9: Key Exchange
# ==================================================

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


# ==================================================
# Chapter 10: RSA
# ==================================================

# ── 10.1 With Small Numbers ────────


n, e, d = 61 * 53, 17, 2753
m = 65
c = pow(m, e, n)
print(f"ciphertext {c}, decrypted {pow(c, d, n)}")


# ── 10.2 Why Only the Private Key Undoes It ────────


def rsa_keygen(bits, rng, e=65537):
    """Make an RSA key (n, e, d)"""
    while True:
        p = random_prime(bits // 2, rng)
        q = random_prime(bits // 2, rng)
        phi_n = (p - 1) * (q - 1)
        n = p * q
        if (p != q and n.bit_length() == bits
                and math.gcd(e, phi_n) == 1):
            return n, e, pow(e, -1, phi_n)


N, E, D = rsa_keygen(2048, random.Random(21))
print(f"n has {N.bit_length()} bits"
      f" ({len(str(N))} digits)")


def to_int(b):
    return int.from_bytes(b, "big")


def to_bytes(x):
    size = (x.bit_length() + 7) // 8
    return x.to_bytes(size, "big")


ct = pow(to_int(b"attack at dawn"), E, N)
print(to_bytes(pow(ct, D, N)))


# ── 10.3 Signatures ────────


def rsa_sign(msg, n, d):
    h = to_int(sha256(msg))
    return pow(h, d, n)


def rsa_verify(msg, sig, n, e):
    return pow(sig, e, n) == to_int(sha256(msg))


sig = rsa_sign(b"pay bob 100 dollars", N, D)
print(rsa_verify(b"pay bob 100 dollars", sig, N, E))
print(rsa_verify(b"pay bob 900 dollars", sig, N, E))


# ── 10.4 Breaking Textbook RSA ────────


# the ciphertext that was sent
answer = pow(to_int(b"no"), E, N)
for guess in [b"yes", b"no"]:
    if pow(to_int(guess), E, N) == answer:
        print("the message is", guess)


n3, e3, d3 = rsa_keygen(2048, random.Random(22), e=3)
c3 = pow(to_int(b"top secret"), e3, n3)
print(to_bytes(icbrt(c3)))


msg = b"the meeting is moved to friday at noon. " * 3
keys = [rsa_keygen(1024, random.Random(23 + i), e=3)
        for i in range(3)]
cts = [pow(to_int(msg), 3, k[0]) for k in keys]
cube = crt(cts, [k[0] for k in keys])
print(to_bytes(icbrt(cube))[:40])


# "pay 100"
c = pow(100, E, N)
# Eve tampers with it
c2 = c * pow(2, E, N) % N
print(pow(c2, D, N))


# ── 10.5 When the Private Key Is Too Small ────────


def convergents(a, b):
    """Yield convergents (num, den) of a/b"""
    h0, h1, k0, k1 = 0, 1, 1, 0
    while b:
        t = a // b
        a, b = b, a - t * b
        h0, h1 = h1, t * h1 + h0
        k0, k1 = k1, t * k1 + k0
        yield h1, k1


print(list(convergents(17, 3120)))


def wiener(e, n):
    """Find d from an RSA key whose d is too small"""
    for k, d in convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi_n = (e * d - 1) // k
        # = p + q
        s = n - phi_n + 1
        # (p - q)^2
        disc = s * s - 4 * n
        root = math.isqrt(max(disc, 0))
        if disc >= 0 and root * root == disc:
            return d
    return None


rng = random.Random(26)
p, q = random_prime(512, rng), random_prime(512, rng)
nw, phw = p * q, (p - 1) * (q - 1)
while True:
    # a d that is too small
    dw = rng.getrandbits(250) | 1
    if math.gcd(dw, phw) == 1:
        break
ew = pow(dw, -1, phw)
print(f"n has {nw.bit_length()} bits, "
      f"d has {dw.bit_length()} bits")
print("d from public key:", wiener(ew, nw) == dw)


# ── 10.6 OAEP: Mixing In Randomness Before Encrypting ────────


# length of SHA-256
H_LEN = 32


def mgf1(seed, length):
    out = b""
    for i in range((length + H_LEN - 1) // H_LEN):
        out += sha256(seed + i.to_bytes(4, "big"))
    return out[:length]


def oaep_encrypt(msg, n, e, rng):
    k = (n.bit_length() + 7) // 8
    max_len = k - 2 * H_LEN - 2
    if len(msg) > max_len:
        raise ValueError("message too long")
    ps = b"\x00" * (max_len - len(msg))
    db = sha256(b"") + ps + b"\x01" + msg
    seed = rng.randbytes(H_LEN)
    masked_db = xor(db, mgf1(seed, len(db)))
    masked_seed = xor(seed, mgf1(masked_db, H_LEN))
    em = b"\x00" + masked_seed + masked_db
    return pow(to_int(em), e, n)


def oaep_decrypt(c, n, d):
    if not (0 <= c < n):
        raise ValueError("ciphertext out of range")
    k = (n.bit_length() + 7) // 8
    em = pow(c, d, n).to_bytes(k, "big")
    masked_seed = em[1:1 + H_LEN]
    masked_db = em[1 + H_LEN:]
    seed = xor(masked_seed, mgf1(masked_db, H_LEN))
    db = xor(masked_db, mgf1(seed, len(masked_db)))
    rest = db[H_LEN:].lstrip(b"\x00")
    hash_ok = hmac.compare_digest(
        db[:H_LEN], sha256(b""))
    if (em[0] != 0 or not hash_ok
            or rest[:1] != b"\x01"):
        raise ValueError("bad padding")
    return rest[1:]


rng = random.Random(27)
c1 = oaep_encrypt(b"no", N, E, rng)
c2 = oaep_encrypt(b"no", N, E, rng)
print("same plaintext, new ciphertext:", c1 != c2)
print(oaep_decrypt(c1, N, D))
try:
    oaep_decrypt(c1 * pow(2, E, N) % N, N, D)
except ValueError as err:
    print("tampered ciphertext:", err)


# ==================================================
# Chapter 11: Elliptic-Curve Cryptography
# ==================================================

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


# ==================================================
# Chapter 12: Signatures and Certificates
# ==================================================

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


# ==================================================
# Chapter 13: What Shor's Algorithm Breaks
# ==================================================

# ── 13.1 Turning Factoring into Finding a Period ────────


def factor_by_order(N, a):
    """Factor N from the order of a (found naively)"""
    g = math.gcd(a, N)
    if g != 1:
        # lucky: we drew a factor
        return g
    # this is the part quantum makes fast
    r = order(a, N)
    if r % 2:
        return None
    h = pow(a, r // 2, N)
    if h == N - 1:
        return None
    return math.gcd(h - 1, N)


for n_val, a in [(15, 7), (21, 2), (3233, 3)]:
    f = factor_by_order(n_val, a)
    r = order(a, n_val)
    print(f"N={n_val:5}  a={a}  order {r:4}  "
          f"factors {f} × {n_val // f}")


# ── 13.2 Quantum Computers Are Good at Finding Periods ────────


import cmath


def shor_distribution(N, a, Q, x0_value=1):
    """Simulate the quantum part: P(each outcome)"""
    # suppose measuring a^x mod N gave x0_value
    xs = [x for x in range(Q)
          if pow(a, x, N) == x0_value]
    amp = 1 / math.sqrt(len(xs))
    probs = []
    # Fourier transform
    for y in range(Q):
        s = sum(cmath.exp(2j * math.pi * x * y / Q)
                for x in xs)
        probs.append(abs(s * amp / math.sqrt(Q)) ** 2)
    return probs


probs = shor_distribution(15, 7, 256)
peaks = [(y, p) for y, p in enumerate(probs)
         if p > 0.01]
for y, p in peaks:
    print(f"y = {y:3}  prob {p:.3f}  y/Q = {y}/256")


def period_from(y, Q, N, a):
    """Find a's period from denominators of y/Q"""
    for _, r in convergents(y, Q):
        if 0 < r < N and pow(a, r, N) == 1:
            return r
    return None


for y, _ in peaks[1:]:
    r = period_from(y, 256, 15, 7)
    print(f"y = {y:3}  -> period {r}")


# ==================================================
# Chapter 14: Lattice Cryptography
# ==================================================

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


# ==================================================
# Chapter 15: Zero-Knowledge Proofs
# ==================================================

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


# ==================================================
# Chapter 16: The Big Picture of Cryptography
# ==================================================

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
