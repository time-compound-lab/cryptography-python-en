"""Chapter 3: A Perfectly Secure Cipher

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 3 (runs Chapters 1-2 first).
"""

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
