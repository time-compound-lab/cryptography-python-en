"""Chapter 16: The Big Picture of Cryptography: how to write it in practice (external library)

Requires pip install cryptography first.
"""
# External library (pip install cryptography)
import secrets
from cryptography.hazmat.primitives.ciphers import (
    aead,
)
from cryptography.exceptions import InvalidTag

key = aead.AESGCM.generate_key(bit_length=256)
gcm = aead.AESGCM(key)
# a fresh 96-bit nonce every time
nonce = secrets.token_bytes(12)
# protected, not encrypted (key ID, version)
aad = b"key-id:2026-12|v1"
# prepend the nonce to the ciphertext
blob = nonce + gcm.encrypt(nonce, b"secret", aad)
try:
    pt = gcm.decrypt(blob[:12], blob[12:], aad)
except InvalidTag:
    # tampered or wrong key; don't tell the sender why
    pt = None


# External library (pip install cryptography)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf import hkdf

derived = hkdf.HKDF(
    algorithm=hashes.SHA256(), length=32,
    # both sides use the same salt (it may be public).
    # None (all zeros) is also allowed: Extract
    # still makes ECDH output uniform
    salt=None, info=b"app-enc-v1",
).derive(b"shared-secret-material")


# External library (pip install cryptography)
from cryptography.hazmat.primitives.asymmetric \
    import ed25519

sk = ed25519.Ed25519PrivateKey.generate()
sig = sk.sign(b"pay bob 100 dollars")
sk.public_key().verify(sig, b"pay bob 100 dollars")
