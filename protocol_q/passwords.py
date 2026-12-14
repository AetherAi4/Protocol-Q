"""Fixed-cost Argon2id password verification. Passwords are exact, nonempty bytes."""
import os
import re

from cryptography.exceptions import InvalidKey, UnsupportedAlgorithm
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


class PasswordRefused(ValueError):
    """Invalid password input, unsupported verifier or unavailable KDF."""


# RFC 9106 section 4, second recommended profile. Never honor costs from a record.
_PHC = re.compile(r"\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}")


def _check(password):
    if not isinstance(password, bytes) or not 1 <= len(password) <= 1024:
        raise PasswordRefused("Supply 1 to 1024 password bytes")


def _kdf(salt, *, domain=None):
    try:
        return Argon2id(salt=salt, length=32, iterations=3, lanes=4,
                        memory_cost=65536, ad=domain)
    except UnsupportedAlgorithm as exc:
        raise PasswordRefused("Argon2id unavailable") from exc


def hash_password(password: bytes) -> str:
    """Return a fresh Argon2id PHC verifier."""
    _check(password)
    return _kdf(os.urandom(16)).derive_phc_encoded(password)


def verify_password(password: bytes, verifier: str) -> bool:
    """Return False for a mismatch. Refuse unsupported profiles before hashing."""
    _check(password)
    if not isinstance(verifier, str) or not _PHC.fullmatch(verifier):
        raise PasswordRefused("Unsupported password verifier")
    try:
        Argon2id.verify_phc_encoded(password, verifier)
    except InvalidKey:
        return False
    except UnsupportedAlgorithm as exc:
        raise PasswordRefused("Argon2id unavailable") from exc
    return True
