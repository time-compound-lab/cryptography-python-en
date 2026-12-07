"""Chapter 13: What Shor's Algorithm Breaks

This file does not run alone; it uses earlier chapters.
Run it with python3 run.py 13 (runs Chapters 1-12 first).
"""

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
