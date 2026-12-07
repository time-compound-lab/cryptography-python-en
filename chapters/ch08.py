"""Chapter 8: The World of Remainders

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 8 (runs Chapters 1-7 first).
"""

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
