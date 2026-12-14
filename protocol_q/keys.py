"""Opt-in native key generation and password-encrypted identity and PSK records."""
from dataclasses import dataclass, field
import hashlib
import hmac
import os
from pathlib import Path
import re
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import custody, identity, passwords, psk, token_custody


class KeyRefused(custody.CustodyRefused):
    """A purpose, record, password or key did not pass validation."""


_MAGIC = b"Protocol-Q/password/v1\0"
_IDENTITY, _PSK = b"I", b"P"
_SALT, _NONCE, _TAG = 16, 12, 16
_HEADER = len(_MAGIC) + 1 + _SALT + _NONCE


def _expand(root, label, length):
    # Labels are internal constants. The random root is never persisted or user-supplied.
    return HKDF(hashes.SHA512(), length, b"Protocol-Q/keygen/v1\0", label).derive(root)


def _new_identity(name, suite):
    from .native import ML_DSA, ML_KEM

    if suite not in ("v1", "cnsa2"):
        raise KeyRefused("Choose a native identity suite")
    identity._check_name(name)
    sign_oid, kem_oid = identity.PROFILES[suite]
    root = os.urandom(64)
    prefix = b"delivery/" + suite.encode("ascii") + b"/"
    signing = ML_DSA[sign_oid][1].from_seed_bytes(
        _expand(root, prefix + b"sign/" + sign_oid.encode("ascii"), 32))
    decrypting = ML_KEM[kem_oid][1].from_seed_bytes(
        _expand(root, prefix + b"decrypt/" + kem_oid.encode("ascii"), 64))
    return identity._native_bundle(name, signing, decrypting)


def generate_psk() -> bytes:
    """Generate an independent 256-bit v2 PSK in memory."""
    return _expand(os.urandom(64), b"delivery/v2/psk", 32)


def _cipher(password, purpose, salt):
    passwords._check(password)
    key = passwords._kdf(salt, domain=_MAGIC + purpose).derive(password)
    return AESGCM(key)


def _unlock(record, purpose, get_password):
    if (not record.startswith(_MAGIC + purpose) or len(record) <= _HEADER + _TAG
            or len(record) > custody._LIMIT):
        raise KeyRefused("Invalid password record")
    header = record[:_HEADER]
    salt, nonce = header[-_SALT - _NONCE:-_NONCE], header[-_NONCE:]
    try:
        return _cipher(get_password(), purpose, salt).decrypt(nonce, record[_HEADER:], header)
    except InvalidTag:
        raise KeyRefused("Password or record refused") from None


def _store(data, purpose, output, password):
    salt, nonce = os.urandom(_SALT), os.urandom(_NONCE)
    header = _MAGIC + purpose + salt + nonce
    record = header + _cipher(password, purpose, salt).encrypt(nonce, data, header)
    if not hmac.compare_digest(data, _unlock(record, purpose, lambda: password)):
        raise KeyRefused("Password record readback failed")
    return custody._publish(record, output)


def create_identity(name: str, output: Path, password: bytes, *, suite="v1") -> str:
    """Store a fresh identity and its public bundle together. Return the record SHA-256."""
    passwords._check(password)
    keys, public = _new_identity(name, suite)
    custody._check_identity(keys, public)
    return _store(len(public).to_bytes(4, "big") + public + keys, _IDENTITY, output, password)


def store_psk(secret: bytes, output: Path, password: bytes) -> str:
    """Protect exact PSK bytes, including a PSK received from the other peer."""
    if not isinstance(secret, bytes) or not psk.MIN_KEY <= len(secret) <= psk.MAX_KEY:
        raise KeyRefused("Invalid PSK")
    return _store(secret, _PSK, output, password)


@dataclass(frozen=True)
class _PasswordRecord:
    record: Path
    pin: str
    get_password: Callable[[], bytes] = field(repr=False)

    def __post_init__(self):
        if (not isinstance(self.record, Path) or not callable(self.get_password)
                or not isinstance(self.pin, str) or not re.fullmatch("[a-fA-F0-9]{64}", self.pin)):
            raise KeyRefused("Expected a record path, SHA-256 and password callback")

    def _read(self, purpose):
        raw = custody._read(self.record)
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), self.pin.lower()):
            raise KeyRefused("Password record pin mismatch")
        return _unlock(raw, purpose, self.get_password)


class PasswordIdentity(_PasswordRecord):
    """A password-protected native identity, unlocked separately for each operation."""

    def _parts(self):
        data = self._read(_IDENTITY)
        end = 4 + int.from_bytes(data[:4], "big")
        if not 4 < end < len(data):
            raise KeyRefused("Invalid identity record")
        return data[end:], data[4:end]

    def public_bundle(self) -> bytes:
        keys, public = self._parts()
        custody._check_identity(keys, public)
        return public

    def _operation_key(self, leaf, *, signing):
        keys, public = self._parts()
        return custody._operation_key(keys, public, leaf, signing=signing)


class PasswordPSK(_PasswordRecord):
    """A password-protected v2 PSK. The SDK resolves it when the layer is needed."""

    def _load(self):
        secret = self._read(_PSK)
        if not psk.MIN_KEY <= len(secret) <= psk.MAX_KEY:
            raise KeyRefused("Invalid PSK")
        return secret


# Keep the allowlist shared by the SDK and low-level pin checks.
IdentityRef = custody.ProtectedIdentity | PasswordIdentity | token_custody.TokenIdentity
PSKRef = custody.ProtectedPSK | PasswordPSK | token_custody.TokenPSK
