"""Pinned, single-recipient Protocol-Q delivery API."""
from dataclasses import dataclass
from pathlib import Path
import re
from subprocess import SubprocessError

from . import psk as psk_layer
from .custody import ProtectedIdentity, ProtectedPSK


class DeliveryRefused(ValueError):
    """The selected provider or delivery policy refused the operation."""


class InputRefused(DeliveryRefused):
    """Invalid input, pin, suite, authentication or profile."""


class StorageRefused(DeliveryRefused):
    """A required path was unavailable or output could not be created."""


class ProviderRefused(DeliveryRefused):
    """The provider process failed or timed out."""


@dataclass(frozen=True)
class Peer:
    certificate: Path
    sha256: str

    def __post_init__(self):
        if not isinstance(self.certificate, Path):
            raise InputRefused("Expected a certificate path")
        if not isinstance(self.sha256, str) or not re.fullmatch("[0-9a-fA-F]{64}", self.sha256):
            raise InputRefused("Expected a 64-digit SHA-256 certificate pin")


@dataclass(frozen=True)
class Channel:
    """One direction of delivery. Supply independently confirmed leaf pins."""
    sender: Peer
    recipient: Peer
    profile: str

    def __post_init__(self):
        if self.profile not in ("v1", "v2"):
            raise InputRefused("Choose v1 or v2 explicitly")
        if not all(isinstance(peer, Peer) for peer in (self.sender, self.recipient)):
            raise InputRefused("Both peers must be pinned")

    def seal_file(self, backend, source: Path, output: Path, signing_key: Path | ProtectedIdentity,
                  *, suite="v1", psk=None) -> str:
        return self._deliver(backend, "seal", source, output, signing_key,
                             suite=suite, psk=psk)

    def open_file(self, backend, source: Path, output: Path, decryption_key: Path | ProtectedIdentity,
                  *, min_suite=None, psk=None) -> str:
        return self._deliver(backend, "open", source, output, decryption_key,
                             min_suite=min_suite, psk=psk)

    def seal_bytes(self, backend, data: bytes, signing_key: Path | ProtectedIdentity, *,
                   suite="v1", psk=None) -> bytes:
        return self._memory(backend, "seal", data, signing_key, suite=suite, psk=psk)

    def open_bytes(self, backend, wire: bytes, decryption_key: Path | ProtectedIdentity, *,
                   min_suite=None, psk=None) -> bytes:
        return self._memory(backend, "open", wire, decryption_key,
                            min_suite=min_suite, psk=psk)

    def _memory(self, backend, action, data, key, **options):
        from .delivery import _deliver_payload

        if not isinstance(data, bytes):
            raise InputRefused("Expected immutable bytes")
        result, _ = self._run(_deliver_payload, backend, action, data, key=key, **options)
        return result

    def _deliver(self, backend, action, source, output, key, **options):
        from .delivery import deliver_file

        if not isinstance(source, Path) or not isinstance(output, Path):
            raise InputRefused("Expected source and output paths")
        return self._run(deliver_file, backend, action, source, output, key=key, **options)

    def _run(self, operation, backend, action, *args, key, **options):
        if not isinstance(key, (Path, ProtectedIdentity)):
            raise InputRefused("Expected a private key path or protected identity")
        psk = options["psk"]
        if psk is not None and not isinstance(psk, ProtectedPSK) and (
                not isinstance(psk, bytes) or not psk_layer.MIN_KEY <= len(psk) <= psk_layer.MAX_KEY):
            raise InputRefused("Invalid pre-shared key")
        try:
            return operation(
                backend, action, *args, self.recipient.certificate,
                self.sender.certificate, key, profile=self.profile,
                sender_sha256=self.sender.sha256.lower(),
                recipient_sha256=self.recipient.sha256.lower(), **options)
        except ValueError as exc:
            raise InputRefused("Protocol-Q refused delivery") from exc
        except OSError as exc:
            raise StorageRefused("Delivery I/O failed") from exc
        except (RuntimeError, SubprocessError) as exc:
            raise ProviderRefused("Delivery provider failed") from exc
