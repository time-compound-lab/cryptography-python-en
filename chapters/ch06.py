"""Chapter 6: Modes of Operation

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 6 (runs Chapters 1-5 first).
"""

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


print("eavesdropped", len(CAPTURED), "bytes")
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
