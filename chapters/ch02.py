"""Chapter 2: The Vigenère Cipher and Enigma

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 2 (runs Chapters 1-1 first).
"""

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
