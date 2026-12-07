"""Chapter 1: What Is a Cipher?

Run: python3 chapters/ch01.py
"""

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
    """Share of characters that match the plaintext"""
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
