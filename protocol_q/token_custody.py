"""Opt-in PKCS#11 envelope protection for native identity and PSK records.

The token protects a fresh data key. The host uses the recovered secrets in
memory. No claim of device-resident ML-DSA or ML-KEM operations is made.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import os
from pathlib import Path
import re
import threading
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import custody, psk


class TokenRefused(custody.CustodyRefused):
    """A provider, policy or protected record check failed."""


class SlotPolicy(Enum):
    HARDWARE = b"H"
    SOFTWARE_TEST = b"T"


_MAGIC = b"Protocol-Q/PKCS11/v1\0"
_IDENTITY, _PSK = b"I", b"P"
_LOCK = threading.Lock()
_LOADED = {}  # python-pkcs11 caches modules by path for the life of the process.


def _require(ok, message="Token custody refused"):
    if not ok:
        raise TokenRefused(message)


def _digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-fA-F]{64}", value)


@dataclass(frozen=True)
class TokenKey:
    """Caller-provisioned, dedicated AES-256 key. Selectors never come from a record."""
    module: Path
    module_sha256: str
    serial: bytes
    key_id: bytes
    get_pin: Callable[[], str] = field(repr=False)
    policy: SlotPolicy = SlotPolicy.HARDWARE

    def __post_init__(self):
        _require(isinstance(self.module, Path) and self.module.is_absolute()
                 and _digest(self.module_sha256) and isinstance(self.policy, SlotPolicy)
                 and isinstance(self.serial, bytes) and 1 <= len(self.serial) <= 16
                 and self.serial.strip() == self.serial and b"\0" not in self.serial
                 and isinstance(self.key_id, bytes) and 16 <= len(self.key_id) <= 32
                 and callable(self.get_pin), "Invalid token configuration")

    def _prefix(self, purpose):
        selector = bytes([len(self.serial)]) + self.serial + self.key_id
        return _MAGIC + purpose + self.policy.value + hashlib.sha256(selector).digest()

    def _provider(self):
        path = self.module.resolve(strict=True)
        _require(path.is_file(), "Invalid PKCS#11 module")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(128 * 1024):
                digest.update(chunk)
        pin = self.module_sha256.lower()
        _require(hmac.compare_digest(digest.hexdigest(), pin) and _LOADED.get(path, pin) == pin,
                 "PKCS#11 module pin mismatch")
        import pkcs11 as p

        lib = p.lib(str(path))
        _LOADED[path] = pin
        token = lib.get_token(token_serial=self.serial)
        self._check_slot(p, token)
        caps = token.slot.get_mechanism_info(p.Mechanism.AES_GCM).flags
        required = p.MechanismFlag.ENCRYPT | p.MechanismFlag.DECRYPT
        _require(caps & required == required, "Token lacks AES-GCM operations")
        return p, token

    def _check_slot(self, p, token):
        _require(token.serial == self.serial)
        hardware = bool(token.slot.flags & p.SlotFlag.HW_SLOT)
        _require(hardware == (self.policy is SlotPolicy.HARDWARE), "Slot policy mismatch")
        flags = p.TokenFlag
        needed = flags.TOKEN_INITIALIZED | flags.USER_PIN_INITIALIZED | flags.LOGIN_REQUIRED
        blocked = (flags.USER_PIN_LOCKED | flags.USER_PIN_COUNT_LOW | flags.USER_PIN_FINAL_TRY
                   | flags.USER_PIN_TO_BE_CHANGED)
        _require(token.flags & needed == needed and not token.flags & blocked, "Token login unavailable")

    def _key(self, p, session):
        a = p.Attribute
        query = {a.CLASS: p.ObjectClass.SECRET_KEY, a.KEY_TYPE: p.KeyType.AES, a.ID: self.key_id}
        # Close the search before logout even when a duplicate ID is found.
        with closing(session.get_objects(query)) as matches:
            key = next(matches, None)
            _require(key is not None and next(matches, None) is None, "Expected exactly one AES key")
        _require(key[a.ID] == self.key_id and key[a.VALUE_LEN] == 32
                 and key[a.KEY_GEN_MECHANISM] == p.Mechanism.AES_KEY_GEN
                 and all(key[k] is True for k in (
                     a.TOKEN, a.PRIVATE, a.LOCAL, a.SENSITIVE, a.ALWAYS_SENSITIVE,
                     a.NEVER_EXTRACTABLE, a.ENCRYPT, a.DECRYPT))
                 and all(key[k] is False for k in (
                     a.EXTRACTABLE, a.MODIFIABLE, a.COPYABLE, a.WRAP, a.UNWRAP,
                     a.DERIVE, a.SIGN, a.VERIFY)), "Token key policy mismatch")
        return key

    def _process(self, header, data, *, seal):
        # PKCS#11 login/logout can affect other sessions on the same token.
        # Refuse overlapping operations, including reentry from the PIN callback.
        _require(_LOCK.acquire(blocking=False), "Token custody busy")
        try:
            p, token = self._provider()
            pin = self.get_pin()
            _require(isinstance(pin, str) and 0 < len(pin) <= 1024 and "\0" not in pin)
            # Token selection can change during a credential prompt.
            self._check_slot(p, token.slot.get_token())
            with token.open(rw=False, user_pin=pin) as session:
                self._check_slot(p, token.slot.get_token())
                key = self._key(p, session)
                params = dict(mechanism=p.Mechanism.AES_GCM,
                              mechanism_param=p.GCMParams(header[-12:], header, 128))
                wrapped = key.encrypt(data, **params) if seal else data
                _require(isinstance(wrapped, bytes) and len(wrapped) == 48)
                clear = key.decrypt(wrapped, **params)
                _require(isinstance(clear, bytes) and len(clear) == 32)
                if seal:
                    _require(hmac.compare_digest(clear, data), "Token readback failed")
                return wrapped if seal else clear
        except Exception:
            # Provider and callback diagnostics can contain sensitive information.
            raise TokenRefused("Token operation unavailable or refused") from None
        finally:
            _LOCK.release()


def _store(data, purpose, output, token):
    _require(isinstance(token, TokenKey) and isinstance(output, Path))
    if os.path.lexists(output):
        raise FileExistsError(output)
    header = token._prefix(purpose) + os.urandom(12)
    dek = os.urandom(32)
    wrapped = token._process(header, dek, seal=True)
    aad = header + wrapped + os.urandom(12)
    cipher = AESGCM(dek)
    encrypted = cipher.encrypt(aad[-12:], data, aad)
    _require(hmac.compare_digest(cipher.decrypt(aad[-12:], encrypted, aad), data),
             "Record readback failed")
    record = aad + encrypted
    _require(len(record) <= custody._LIMIT, "Record too large")
    return custody._publish(record, output)


def create_identity(name: str, output: Path, token: TokenKey, *, suite="v1") -> str:
    """Generate a domain-separated native identity and publish only its protected record."""
    from .keys import _new_identity

    private, public = _new_identity(name, suite)
    return _store_identity(private, public, output, token)


def migrate_identity(source: Path, bundle: Path, output: Path, token: TokenKey) -> str:
    """Leave both original files unchanged."""
    return _store_identity(custody._read(source), custody._read(bundle), output, token)


def _store_identity(private, public, output, token):
    custody._check_identity(private, public)
    return _store(len(public).to_bytes(4, "big") + public + private, _IDENTITY, output, token)


def store_psk(secret: bytes, output: Path, token: TokenKey) -> str:
    _require(isinstance(secret, bytes) and psk.MIN_KEY <= len(secret) <= psk.MAX_KEY, "Invalid PSK")
    return _store(secret, _PSK, output, token)


@dataclass(frozen=True)
class _Record:
    record: Path
    pin: str
    token: TokenKey

    def __post_init__(self):
        _require(isinstance(self.record, Path) and _digest(self.pin) and isinstance(self.token, TokenKey),
                 "Expected record path, SHA-256 and token configuration")

    def _read(self, purpose):
        raw = custody._read(self.record)
        _require(hmac.compare_digest(hashlib.sha256(raw).hexdigest(), self.pin.lower()),
                 "Token record pin mismatch")
        prefix = self.token._prefix(purpose)
        end = len(prefix) + 12
        _require(raw.startswith(prefix) and len(raw) > end + 48 + 12 + 16,
                 "Wrong token, purpose, policy or record length")
        dek = self.token._process(raw[:end], raw[end:end+48], seal=False)
        aad = raw[:end+60]
        try:
            return AESGCM(dek).decrypt(aad[-12:], raw[len(aad):], aad)
        except InvalidTag:
            raise TokenRefused("Record authentication failed") from None

    def _check_target(self, target):
        _require(isinstance(target, TokenKey) and target.policy is self.token.policy,
                 "Rewrap requires the same slot policy")


class TokenIdentity(_Record):
    def _parts(self):
        data = self._read(_IDENTITY)
        end = 4 + int.from_bytes(data[:4], "big")
        _require(4 < end < len(data), "Invalid identity record")
        return data[end:], data[4:end]

    def public_bundle(self) -> bytes:
        private, public = self._parts()
        custody._check_identity(private, public)
        return public

    def _operation_key(self, leaf, *, signing):
        return custody._operation_key(*self._parts(), leaf, signing=signing)

    def rewrap(self, output: Path, target: TokenKey) -> str:
        self._check_target(target)
        return _store_identity(*self._parts(), output, target)


class TokenPSK(_Record):
    def _load(self):
        data = self._read(_PSK)
        _require(psk.MIN_KEY <= len(data) <= psk.MAX_KEY, "Invalid recovered PSK")
        return data

    def rewrap(self, output: Path, target: TokenKey) -> str:
        self._check_target(target)
        return store_psk(self._load(), output, target)
