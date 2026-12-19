"""Local, externally checkpointed authority for Q05 detached signatures."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
from pathlib import Path
import re
import tempfile
from types import MappingProxyType

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import delivery
from .nano_canonical import canonical_json
from .signatures import (Artifacts, SignaturePolicy, VerifiedReceipt, _bounded,
                         _guard, _require)

_SCHEMA = "protocol-q/signer-history/v1"
_LIMIT = 4096
_BYTES = 1024 * 1024


@dataclass(frozen=True)
class HistoricalObservation:
    """Evidence of prior observation only, never an authorization decision."""
    receipt: VerifiedReceipt
    observed_at_event: int
    signer_status: str
    history_sha256: str


def _pin(value):
    _require(isinstance(value, str) and re.fullmatch("[0-9a-fA-F]{64}", value),
             "Expected SHA-256 pin")
    return value.lower()


@_guard
def _activation(policy):
    _require(isinstance(policy, SignaturePolicy), "Expected pinned signature policy")
    with tempfile.TemporaryDirectory() as folder:
        _, public = policy._leaf(folder)
        spki = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return ("activate", policy.signer.sha256.lower(), hashlib.sha256(spki).hexdigest())


@dataclass(frozen=True)
class SignerHistory:
    """Immutable single-purpose history. Authenticate the latest digest separately."""
    purpose: str
    suite: str
    _events: tuple[tuple[str, ...], ...] = field(repr=False)
    _status: MappingProxyType = field(init=False, repr=False, compare=False)
    _seen: MappingProxyType = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        _require(isinstance(self.purpose, str) and re.fullmatch("[a-z][a-z0-9.-]{0,63}", self.purpose)
                 and self.suite in ("v1", "cnsa2"), "Invalid history scope")
        _require(isinstance(self._events, tuple) and 1 <= len(self._events) <= _LIMIT,
                 "Invalid history length")
        status, seen, keys = {}, {}, set()
        active = None
        unrevoked = 0
        for index, event in enumerate(self._events, 1):
            _require(isinstance(event, tuple) and len(event) in (2, 3)
                     and isinstance(event[0], str)
                     and all(_pin(v) == v for v in event[1:]), "Malformed history event")
            action, pin = event[:2]
            if action == "activate" and len(event) == 3:
                _require(pin not in status and event[2] not in keys, "Signer or key reused")
                if active is not None:
                    status[active] = "retired"
                active = pin
                status[pin] = "active"
                keys.add(event[2])
                unrevoked += 1
            elif action == "revoke" and len(event) == 2:
                _require(status.get(pin) in ("active", "retired"), "Unknown or revoked signer")
                status[pin] = "revoked"
                unrevoked -= 1
                if active == pin:
                    active = None
            elif action == "observe" and len(event) == 3:
                _require(pin == active and event[2] not in seen, "Invalid receipt observation")
                seen[event[2]] = (pin, index)
            else:
                _require(False, "Unknown history event")
            # Even a full observation log must allow every remaining revocation.
            _require(index + unrevoked <= _LIMIT, "History capacity reserved for revocation")
        object.__setattr__(self, "_status", MappingProxyType(status))
        object.__setattr__(self, "_seen", MappingProxyType(seen))

    @classmethod
    def start(cls, policy: SignaturePolicy) -> SignerHistory:
        event = _activation(policy)
        return cls(policy.purpose, policy.suite, (event,))

    def snapshot(self) -> bytes:
        return canonical_json({"schema": _SCHEMA, "purpose": self.purpose,
                               "suite": self.suite, "events": self._events}).encode("ascii")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.snapshot()).hexdigest()

    @_guard
    def save(self, output: Path) -> None:
        _require(isinstance(output, Path), "Expected a new history path")
        delivery._publish(self.snapshot(), output)

    @classmethod
    @_guard
    def load(cls, source: bytes | Path, expected_sha256: str, *,
             previous: SignerHistory | None = None) -> SignerHistory:
        wire = _bounded(source, _BYTES)
        _require(hmac.compare_digest(hashlib.sha256(wire).hexdigest(), _pin(expected_sha256)),
                 "History checkpoint mismatch")
        try:
            doc = json.loads(wire.decode("ascii"))
        except RecursionError as exc:
            raise ValueError("History nesting exceeded") from exc
        _require(isinstance(doc, dict) and isinstance(doc.get("events"), list)
                 and len(doc["events"]) <= _LIMIT and all(isinstance(e, list) for e in doc["events"]),
                 "Malformed history")
        result = cls(doc["purpose"], doc["suite"], tuple(map(tuple, doc["events"])))
        _require(result.snapshot() == wire, "Noncanonical history or unknown schema")
        if previous is not None:
            _require(isinstance(previous, cls) and previous.purpose == result.purpose
                     and previous.suite == result.suite
                     and result._events[:len(previous._events)] == previous._events,
                     "History rollback or fork")
        return result

    def _append(self, event):
        return SignerHistory(self.purpose, self.suite, self._events + (event,))

    def _scope(self, policy):
        _require(isinstance(policy, SignaturePolicy) and self.purpose == policy.purpose
                 and self.suite == policy.suite, "Wrong history purpose or suite")

    def rotate(self, replacement: SignaturePolicy) -> SignerHistory:
        self._scope(replacement)
        return self._append(_activation(replacement))

    def revoke(self, signer_sha256: str) -> SignerHistory:
        return self._append(("revoke", _pin(signer_sha256)))

    def current(self, policy: SignaturePolicy) -> SignaturePolicy:
        """Check this snapshot immediately before a Q05 signing or verification call."""
        self._scope(policy)
        _require(self._status.get(policy.signer.sha256.lower()) == "active",
                 "Signer is not active")
        return policy

    def _record(self, result):
        return self._append(("observe", result.signer_sha256, result.receipt_sha256))

    def observe_bytes(self, policy: SignaturePolicy, data: bytes, receipt: bytes) -> SignerHistory:
        return self._record(self.current(policy).verify_bytes(data, receipt))

    def observe_file(self, policy: SignaturePolicy, source: Path, receipt: Path) -> SignerHistory:
        return self._record(self.current(policy).verify_file(source, receipt))

    def observe_manifest(self, policy: SignaturePolicy, manifest: bytes | Path,
                         artifacts: Artifacts, receipt: bytes | Path) -> SignerHistory:
        return self._record(self.current(policy).verify_manifest(manifest, artifacts, receipt))

    def _historical(self, result):
        entry = self._seen.get(result.receipt_sha256)
        _require(entry is not None and entry[0] == result.signer_sha256,
                 "No prior observation for this exact receipt")
        return HistoricalObservation(result, entry[1], self._status[result.signer_sha256], self.sha256)

    def historical_bytes(self, policy: SignaturePolicy, data: bytes,
                         receipt: bytes) -> HistoricalObservation:
        self._scope(policy)
        return self._historical(policy.verify_bytes(data, receipt))

    def historical_file(self, policy: SignaturePolicy, source: Path,
                        receipt: Path) -> HistoricalObservation:
        self._scope(policy)
        return self._historical(policy.verify_file(source, receipt))

    def historical_manifest(self, policy: SignaturePolicy, manifest: bytes | Path,
                            artifacts: Artifacts, receipt: bytes | Path) -> HistoricalObservation:
        self._scope(policy)
        return self._historical(policy.verify_manifest(manifest, artifacts, receipt))
