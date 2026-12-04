"""Optional pre-shared key layer for the v2 layout.

The file is encrypted with AES-256-GCM under a key derived from a secret both people already
hold, before the CMS layers are built. Reading the file then needs the recipient's ML-KEM key
and the pre-shared key. This is a second layer under the envelope, not a change to how CMS
derives its own keys, and it does nothing for authorship: the signature is unchanged.
"""
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MIN_KEY, MAX_KEY = 32, 1024
_LABEL = b"protocol-q pre-shared key layer v1\x00"
_SALT, _NONCE, _TAG = 32, 12, 16
OVERHEAD = _SALT + _NONCE + _TAG


class PskError(ValueError):
    """The pre-shared key or the layer it protects was refused."""


def load(path: Path) -> bytes:
    """The key is the exact bytes of the file. Nothing is trimmed or decoded."""
    with Path(path).open("rb") as stream:
        key = stream.read(MAX_KEY + 1)
    if not MIN_KEY <= len(key) <= MAX_KEY:
        raise PskError(f"A pre-shared key file holds {MIN_KEY} to {MAX_KEY} bytes")
    return key


def _cipher(key, salt, sender_pin, recipient_pin):
    info = _LABEL + sender_pin + recipient_pin
    return AESGCM(HKDF(hashes.SHA256(), 32, salt, info).derive(key)), info


def wrap(key: bytes, data: bytes, sender_pin: bytes, recipient_pin: bytes) -> bytes:
    salt, nonce = os.urandom(_SALT), os.urandom(_NONCE)
    cipher, bound = _cipher(key, salt, sender_pin, recipient_pin)
    return salt + nonce + cipher.encrypt(nonce, data, bound)


def unwrap(key: bytes, layer: bytes, sender_pin: bytes, recipient_pin: bytes) -> bytes:
    if len(layer) < OVERHEAD:
        raise PskError("Malformed pre-shared key layer")
    salt, nonce, body = layer[:_SALT], layer[_SALT:_SALT + _NONCE], layer[_SALT + _NONCE:]
    cipher, bound = _cipher(key, salt, sender_pin, recipient_pin)
    try:
        return cipher.decrypt(nonce, body, bound)
    except InvalidTag:
        raise PskError("Pre-shared key does not open this envelope") from None
