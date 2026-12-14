"""Pinned, single-recipient Protocol-Q delivery API."""
from dataclasses import dataclass
from pathlib import Path
import re


class DeliveryRefused(ValueError):
    """The selected provider or delivery policy refused the operation."""


@dataclass(frozen=True)
class Peer:
    certificate: Path
    sha256: str

    def __post_init__(self):
        if not isinstance(self.sha256, str) or not re.fullmatch("[0-9a-fA-F]{64}", self.sha256):
            raise ValueError("Expected a 64-digit SHA-256 certificate pin")


@dataclass(frozen=True)
class Channel:
    """One direction of delivery. Supply independently confirmed leaf pins."""
    sender: Peer
    recipient: Peer
    profile: str

    def __post_init__(self):
        if self.profile not in ("v1", "v2"):
            raise ValueError("Choose v1 or v2 explicitly")
        if not all(isinstance(peer, Peer) for peer in (self.sender, self.recipient)):
            raise TypeError("Both peers must be pinned")

    def seal_file(self, backend, source: Path, output: Path, signing_key: Path,
                  *, suite="v1", psk=None) -> str:
        return self._deliver(backend, "seal", source, output, signing_key,
                             suite=suite, psk=psk)

    def open_file(self, backend, source: Path, output: Path, decryption_key: Path,
                  *, min_suite=None, psk=None) -> str:
        return self._deliver(backend, "open", source, output, decryption_key,
                             min_suite=min_suite, psk=psk)

    def _deliver(self, backend, action, source, output, key, **options):
        from .delivery import deliver_file

        try:
            return deliver_file(
                backend, action, source, output, self.recipient.certificate,
                self.sender.certificate, key, profile=self.profile,
                sender_sha256=self.sender.sha256.lower(),
                recipient_sha256=self.recipient.sha256.lower(), **options)
        except ValueError as exc:
            raise DeliveryRefused("Protocol-Q refused delivery") from exc
