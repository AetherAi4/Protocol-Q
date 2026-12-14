"""Pinned ML-DSA detached signatures and receipts for exact artifact manifests."""
from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from functools import wraps
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import tempfile

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from pyasn1.error import PyAsn1Error

from . import delivery, identity, native
from .keys import IdentityRef
from .nano_canonical import canonical_json
from .provider import PROFILES
from .sdk import InputRefused, Peer, StorageRefused

_SCHEMA = "protocol-q/detached/v1"
_MANIFEST = "protocol-q/manifest/v1"
_RECEIPT_LIMIT = 8192
_MANIFEST_LIMIT = 65536
_LABEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
Artifacts = Mapping[str, bytes | Path]


class SignatureRefused(InputRefused):
    """The input, signer, signature or artifact set did not match policy."""


def _require(condition, message):
    if not condition:
        raise SignatureRefused(message)


def _guard(operation):
    @wraps(operation)
    def checked(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except (SignatureRefused, StorageRefused):
            raise
        except OSError as exc:
            raise StorageRefused("Signature I/O failed") from exc
        except (InvalidSignature, UnsupportedAlgorithm, PyAsn1Error, ValueError,
                TypeError, OverflowError, KeyError, IndexError) as exc:
            raise SignatureRefused("Detached signature operation refused") from exc
    return checked


def _bounded(source, limit):
    if isinstance(source, Path):
        with source.open("rb") as stream:
            source = stream.read(limit + 1)
    _require(isinstance(source, bytes) and 0 < len(source) <= limit, "Invalid record size or type")
    return source


def _digest(source):
    if isinstance(source, bytes):
        return len(source), hashlib.sha512(source).hexdigest()
    _require(isinstance(source, Path), "Expected bytes or a file path")
    _require(stat.S_ISREG(source.stat().st_mode), "Expected a regular file")
    digest = hashlib.sha512()
    size = 0
    with source.open("rb") as stream:
        before = os.fstat(stream.fileno())
        while chunk := stream.read(128 * 1024):
            digest.update(chunk)
            size += len(chunk)
        after = os.fstat(stream.fileno())
        _require(before.st_size == size == after.st_size
                 and before.st_mtime_ns == after.st_mtime_ns
                 and os.path.samestat(after, source.stat()), "File changed while hashing")
    return size, digest.hexdigest()


@_guard
def manifest_bytes(artifacts: Artifacts) -> bytes:
    """Build a canonical manifest from caller-selected sources, never paths from a receipt."""
    _require(isinstance(artifacts, Mapping) and 1 <= len(artifacts) <= 128,
             "Supply 1 to 128 named artifacts")
    items = list(artifacts.items())
    _require(len(items) == len(artifacts) and all(
        isinstance(name, str) and _LABEL.fullmatch(name) for name, _ in items)
        and len({name for name, _ in items}) == len(items), "Invalid artifact labels")
    rows = []
    for name, source in sorted(items):
        size, digest = _digest(source)
        rows.append({"name": name, "size": size, "sha512": digest})
    return canonical_json({"schema": _MANIFEST, "artifacts": rows}).encode("ascii")


@dataclass(frozen=True)
class VerifiedReceipt:
    """Local verification result. It carries no trusted time or revocation assertion."""
    signer_sha256: str
    suite: str
    purpose: str
    kind: str
    size: int
    sha512: str
    receipt_sha256: str


@dataclass(frozen=True)
class SignaturePolicy:
    """Expected signer and purpose come from the application on both sides."""
    signer: Peer
    purpose: str
    suite: str = "v1"

    def __post_init__(self):
        _require(isinstance(self.signer, Peer), "A pinned signing leaf is required")
        _require(isinstance(self.purpose, str) and re.fullmatch("[a-z][a-z0-9.-]{0,63}", self.purpose),
                 "Expected a lowercase ASCII purpose of 1 to 64 characters")
        _require(self.suite in ("v1", "cnsa2"), "Unsupported detached signature suite")

    def _message(self, kind, size, digest):
        claims = {"schema": _SCHEMA, "kind": kind, "purpose": self.purpose, "suite": self.suite,
                  "signer_sha256": self.signer.sha256.lower(), "size": size, "sha512": digest}
        context = f"{_SCHEMA}/{kind}/{self.purpose}".encode("ascii")
        return canonical_json(claims).encode("ascii"), context

    def _leaf(self, folder):
        leaf = delivery._snapshot_cert(self.signer.certificate, Path(folder) / "signer.pem",
                                       self.signer.sha256, strict_der=True)
        cert = native.Certificate.from_file(leaf)
        _require(cert.algorithm == PROFILES[self.suite].signature_oid, "Wrong signing suite")
        return leaf, cert.public_key()

    def _sign(self, kind, source, key):
        message, context = self._message(kind, *_digest(source))
        with tempfile.TemporaryDirectory() as folder:
            leaf, public = self._leaf(folder)
            if isinstance(key, IdentityRef):
                operation = key._operation_key(leaf, signing=True)
                _, private = native.load_private_key(operation, native.ML_DSA)
            else:
                _require(isinstance(key, Path), "Expected a signing key or protected identity")
                pem = _bounded(key, 65536).strip()
                _require(identity.PEM_KEY.fullmatch(pem), "Expected one PKCS#8 signing key")
                _, private = native._parse_private_key(pem, native.ML_DSA)
            _require(private.public_key() == public, "Signing key does not match pinned certificate")
            signature = private.sign(message, context)
            public.verify(signature, message, context)
        return _wire(message, signature)

    def _verify(self, kind, source, receipt):
        wire = _bounded(receipt, _RECEIPT_LIMIT)
        size, digest = _digest(source)
        message, context = self._message(kind, size, digest)
        # Only the signature is taken from the wire. All claims are reconstructed locally.
        prefix = _prefix(message)
        _require(wire.startswith(prefix) and wire.endswith(b'"}'), "Receipt claims do not match")
        signature = base64.b64decode(wire[len(prefix):-2], validate=True)
        _require(_wire(message, signature) == wire, "Noncanonical detached receipt")
        with tempfile.TemporaryDirectory() as folder:
            _, public = self._leaf(folder)
            public.verify(signature, message, context)
        return VerifiedReceipt(self.signer.sha256.lower(), self.suite, self.purpose, kind,
                               size, digest, hashlib.sha256(wire).hexdigest())

    @_guard
    def sign_bytes(self, data: bytes, signing_key: Path | IdentityRef) -> bytes:
        _require(isinstance(data, bytes), "Expected immutable bytes")
        return self._sign("content", data, signing_key)

    @_guard
    def verify_bytes(self, data: bytes, receipt: bytes) -> VerifiedReceipt:
        _require(isinstance(data, bytes) and isinstance(receipt, bytes), "Expected immutable bytes")
        return self._verify("content", data, receipt)

    @_guard
    def sign_file(self, source: Path, output: Path, signing_key: Path | IdentityRef) -> None:
        _require(isinstance(source, Path) and isinstance(output, Path), "Expected file paths")
        delivery._publish(self._sign("content", source, signing_key), output)

    @_guard
    def verify_file(self, source: Path, receipt: Path) -> VerifiedReceipt:
        _require(isinstance(source, Path) and isinstance(receipt, Path), "Expected file paths")
        return self._verify("content", source, receipt)

    @_guard
    def sign_manifest(self, manifest: bytes | Path, artifacts: Artifacts,
                      signing_key: Path | IdentityRef, *, output: Path | None = None) -> bytes:
        _require(output is None or isinstance(output, Path), "Expected an output path")
        data = _bounded(manifest, _MANIFEST_LIMIT)
        _check_artifacts(data, artifacts)
        wire = self._sign("manifest", data, signing_key)
        if output is not None:
            delivery._publish(wire, output)
        return wire

    @_guard
    def verify_manifest(self, manifest: bytes | Path, artifacts: Artifacts,
                        receipt: bytes | Path) -> VerifiedReceipt:
        data = _bounded(manifest, _MANIFEST_LIMIT)
        result = self._verify("manifest", data, receipt)
        _check_artifacts(data, artifacts)
        return result


def _check_artifacts(manifest, artifacts):
    _require(hmac.compare_digest(manifest, manifest_bytes(artifacts)), "Manifest does not match artifacts")


def _prefix(message):
    return b'{"claims":' + message + b',"signature":"'


def _wire(message, signature):
    return _prefix(message) + base64.b64encode(signature) + b'"}'
