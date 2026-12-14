"""Opt-in Windows DPAPI custody. Keep the returned record pin in trusted configuration."""
import ctypes
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import os
from pathlib import Path
import re
import ssl
import tempfile

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pyasn1.error import PyAsn1Error

from . import identity, psk


class CustodyRefused(ValueError):
    """The record, policy, identity or Windows protection operation was refused."""


class DPAPIRefused(CustodyRefused):
    """Windows declined the protection or unprotection call."""


class Scope(Enum):
    CURRENT_USER = b"U"
    LOCAL_MACHINE = b"M"  # Explicit opt-in: other accounts on the machine can decrypt.


_UI_FORBIDDEN = 0x01
_LOCAL_MACHINE = 0x04
_LIMIT = 256 * 1024
_MAGIC = b"Protocol-Q/DPAPI/v1\0"


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


def _dpapi(data: bytes, entropy: bytes, scope: Scope, *, protect: bool) -> bytes:
    if os.name != "nt":
        raise CustodyRefused("Windows DPAPI is required")
    crypt = ctypes.WinDLL("crypt32.dll", use_last_error=True)
    free = ctypes.WinDLL("kernel32.dll", use_last_error=True).LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    call = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    pointer, null = ctypes.POINTER(_Blob), ctypes.c_void_p
    # Both description parameters are NULL. Never request interactive prompts.
    call.argtypes = [pointer, null, pointer, null, null, ctypes.c_uint32, pointer]
    call.restype = ctypes.c_int
    flags = _UI_FORBIDDEN
    if protect and scope is Scope.LOCAL_MACHINE:
        flags |= _LOCAL_MACHINE
    buf = ctypes.create_string_buffer(data)
    extra = ctypes.create_string_buffer(entropy)
    source = _Blob(len(data), ctypes.addressof(buf))
    context = _Blob(len(entropy), ctypes.addressof(extra))
    result = _Blob()
    try:
        if not call(ctypes.byref(source), None, ctypes.byref(context), None, None,
                    flags, ctypes.byref(result)):
            raise DPAPIRefused("Windows DPAPI refused the operation")
        if not result.data or not 0 < result.size <= _LIMIT:
            raise CustodyRefused("Invalid DPAPI result")
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.memset(ctypes.addressof(buf), 0, ctypes.sizeof(buf))
        if result.data:
            ctypes.memset(result.data, 0, result.size)
            free(result.data)


def _context(scope, kind):
    if not isinstance(scope, Scope):
        raise CustodyRefused("Choose an explicit Scope value")
    return _MAGIC + scope.value + kind


def _read(path):
    with path.open("rb") as stream:
        data = stream.read(_LIMIT + 1)
    if not 0 < len(data) <= _LIMIT:
        raise CustodyRefused("Invalid custody file size")
    return data


def _store(secret, output, scope, kind):
    context = _context(scope, kind)
    protected = _dpapi(secret, context, scope, protect=True)
    record = context + protected
    if len(record) > _LIMIT or not hmac.compare_digest(
            secret, _dpapi(protected, context, scope, protect=False)):
        raise CustodyRefused("Protection readback failed")
    return _publish(record, output)


def _publish(record, output):
    """Publish a verified protected record without replacing an existing file."""
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        stage = Path(folder) / "protected"
        identity.write_private(stage, record)
        if not hmac.compare_digest(_read(stage), record):
            raise CustodyRefused("Staged record changed")
        os.link(stage, output)
    return hashlib.sha256(record).hexdigest()


def _recover(path, pin, scope, kind):
    context = _context(scope, kind)
    record = _read(path)
    if (not isinstance(pin, str) or not re.fullmatch("[0-9a-fA-F]{64}", pin)
            or not hmac.compare_digest(hashlib.sha256(record).hexdigest(), pin.lower())
            or not record.startswith(context) or len(record) == len(context)):
        raise CustodyRefused("Record pin, purpose or scope mismatch")
    return _dpapi(record[len(context):], context, scope, protect=False)


def _check_identity(data, bundle):
    blocks = identity.PEM_KEY.findall(data)
    if len(blocks) != 2 or identity.PEM_KEY.sub(b"", data).strip():
        raise CustodyRefused("Expected two PKCS#8 keys")
    try:
        certs = (identity._parse_bundle(bundle) if isinstance(bundle, bytes)
                 else identity.read_bundle(bundle))
        for block, der in zip(blocks, certs):
            private = load_pem_private_key(block, password=None)
            public = x509.load_der_x509_certificate(der).public_key()
            if private.public_key() != public:
                raise CustodyRefused("Identity does not match its public bundle")
        return certs, blocks
    except (ValueError, TypeError, UnsupportedAlgorithm, PyAsn1Error, OverflowError,
            KeyError, IndexError) as exc:
        raise CustodyRefused("Unsupported or mismatched identity") from exc


@dataclass(frozen=True)
class ProtectedIdentity:
    """A pinned record reference. Neither private key is cached on this object."""
    record: Path
    pin: str
    bundle: Path
    scope: Scope = Scope.CURRENT_USER

    def __post_init__(self):
        if not isinstance(self.record, Path) or not isinstance(self.bundle, Path):
            raise CustodyRefused("Expected record and public bundle paths")

    def _operation_key(self, leaf: Path, *, signing: bool):
        data = _recover(self.record, self.pin, self.scope, b"identity")
        return _operation_key(data, self.bundle, leaf, signing=signing)


def _operation_key(data, bundle, leaf, *, signing):
    from .native import ML_DSA, ML_KEM, _OperationKey, _parse_private_key

    certs, blocks = _check_identity(data, bundle)
    index = 0 if signing else 1
    # Match the exact pinned leaf, including when a key was reissued.
    der = ssl.PEM_cert_to_DER_cert(leaf.read_text(encoding="ascii").strip())
    if not hmac.compare_digest(der, certs[index]):
        raise CustodyRefused("Protected identity does not own this certificate")
    family = ML_DSA if signing else ML_KEM
    try:
        return _OperationKey(*_parse_private_key(blocks[index], family))
    except (ValueError, TypeError, PyAsn1Error, OverflowError, KeyError, IndexError) as exc:
        raise CustodyRefused("Unsupported native operation key") from exc


@dataclass(frozen=True)
class ProtectedPSK:
    """A pinned PSK record resolved only when the v2 layer needs it."""
    record: Path
    pin: str
    scope: Scope = Scope.CURRENT_USER

    def __post_init__(self):
        if not isinstance(self.record, Path):
            raise CustodyRefused("Expected a record path")

    def _load(self):
        return recover_psk(self.record, self.pin, scope=self.scope)


def migrate_identity(source: Path, bundle: Path, output: Path, *,
                     scope=Scope.CURRENT_USER) -> str:
    """Protect a matching two-key identity, leaving the original untouched."""
    data = _read(source)
    _check_identity(data, bundle)
    return _store(data, output, scope, b"identity")


def recover_identity(path: Path, pin: str, bundle: Path, *,
                     scope=Scope.CURRENT_USER) -> bytes:
    """Recover the exact PKCS#8 bundle in memory after matching both public keys."""
    data = _recover(path, pin, scope, b"identity")
    _check_identity(data, bundle)
    return data


def migrate_psk(source: Path, output: Path, *, scope=Scope.CURRENT_USER) -> str:
    """Protect an existing PSK without changing the input file."""
    return _store(psk.load(source), output, scope, b"psk")


def recover_psk(path: Path, pin: str, *, scope=Scope.CURRENT_USER) -> bytes:
    """Return the exact PSK bytes for the SDK's psk argument."""
    data = _recover(path, pin, scope, b"psk")
    if not psk.MIN_KEY <= len(data) <= psk.MAX_KEY:
        raise CustodyRefused("Invalid recovered PSK size")
    return data
