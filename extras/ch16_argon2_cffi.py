"""Chapter 16: The Big Picture of Cryptography: how to write it in practice (external library)

Requires pip install argon2-cffi first.
"""
# External library (pip install argon2-cffi)
from argon2 import PasswordHasher

# Argon2id (the default)
ph = PasswordHasher()
stored = ph.hash("correct-horse-battery-staple")
ph.verify(stored, "correct-horse-battery-staple")
