"""The CMS operations delivery.py needs, and the OpenSSL implementation of them.

A backend builds and opens the two CMS layers for a named suite. It never decides what is
acceptable: the strict structure checks in delivery.py run on every backend's output and input.
"""
import base64
from pathlib import Path
from typing import Protocol, runtime_checkable

from .provider import PROFILES, Provider

AUTH_ENVELOPED = "1.2.840.113549.1.9.16.1.23"


@runtime_checkable
class Backend(Protocol):
    name: str

    def encrypt_cms(self, data: bytes, recipient_cert: Path, entry=None) -> bytes: ...
    def sign_cms(self, data: bytes, signer_cert: Path, signer_key: Path, entry=None,
                 econtent_type: str | None = None) -> bytes: ...
    def verify_cms(self, wire: bytes, signer_cert: Path) -> bytes: ...
    def decrypt_cms(self, wire: bytes, recipient_cert: Path, recipient_key: Path) -> bytes: ...
    def public_key_der(self, path: Path, kind: str) -> bytes: ...


class OpenSSLBackend:
    """The qualified reference. These are the RC4 command lines plus the suite's own options."""
    name = "openssl"

    def __init__(self, provider: Provider):
        self.provider = provider

    def encrypt_cms(self, data, recipient_cert, entry=None):
        entry = entry or PROFILES["v1"]
        return self.provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                                  "-aes256-wrap", "-recip", recipient_cert, *entry.recipient_options], data)

    def sign_cms(self, data, signer_cert, signer_key, entry=None, econtent_type=None):
        entry = entry or PROFILES["v1"]
        layout = ["-econtent_type", econtent_type] if econtent_type else []
        return self.provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap",
                                  "-outform", "DER", "-signer", signer_cert, "-inkey", signer_key,
                                  *layout, *entry.signing_options], data)

    def verify_cms(self, wire, signer_cert):
        # Only the operator-supplied leaf is eligible. Embedded certificates confer no authority.
        return self.provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                                  "-certfile", signer_cert, "-noverify"], wire)

    def decrypt_cms(self, wire, recipient_cert, recipient_key):
        return self.provider.run(["cms", "-decrypt", "-binary", "-inform", "DER", "-recip", recipient_cert,
                                  "-inkey", recipient_key], wire)

    def public_key_der(self, path, kind):
        """SubjectPublicKeyInfo DER of a certificate ("cert") or of a private key ("key")."""
        args = (["x509", "-in", path, "-noout", "-pubkey"] if kind == "cert"
                else ["pkey", "-in", path, "-pubout"])
        pem = self.provider.run(args).decode("ascii")
        return base64.b64decode("".join(
            line for line in pem.splitlines() if line and not line.startswith("-----")))


def as_backend(value):
    """Accept a Backend, or a bare Provider as RC4 callers pass it."""
    if isinstance(value, Provider):
        return OpenSSLBackend(value)
    if isinstance(value, Backend):
        return value
    raise TypeError("Expected a Protocol-Q backend")
