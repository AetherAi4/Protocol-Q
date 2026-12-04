"""The four CMS operations delivery.py needs, and the OpenSSL implementation of them."""
from pathlib import Path
from typing import Protocol, runtime_checkable

from .provider import PRIMARY, Provider


@runtime_checkable
class Backend(Protocol):
    name: str

    def encrypt_cms(self, data: bytes, recipient_cert: Path) -> bytes: ...
    def sign_cms(self, data: bytes, signer_cert: Path, signer_key: Path) -> bytes: ...
    def verify_cms(self, wire: bytes, signer_cert: Path) -> bytes: ...
    def decrypt_cms(self, wire: bytes, recipient_cert: Path, recipient_key: Path) -> bytes: ...


class OpenSSLBackend:
    """The qualified reference. These are the RC4 command lines, moved here unchanged."""
    name = "openssl"

    def __init__(self, provider: Provider):
        self.provider = provider

    def encrypt_cms(self, data, recipient_cert):
        return self.provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                                  "-aes256-wrap", "-recip", recipient_cert, *PRIMARY.recipient_options], data)

    def sign_cms(self, data, signer_cert, signer_key):
        return self.provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap",
                                  "-outform", "DER", "-signer", signer_cert, "-inkey", signer_key], data)

    def verify_cms(self, wire, signer_cert):
        # Only the operator-supplied leaf is eligible. Embedded certificates confer no authority.
        return self.provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                                  "-certfile", signer_cert, "-noverify"], wire)

    def decrypt_cms(self, wire, recipient_cert, recipient_key):
        return self.provider.run(["cms", "-decrypt", "-binary", "-inform", "DER", "-recip", recipient_cert,
                                  "-inkey", recipient_key], wire)


def as_backend(value):
    """Accept a Backend, or a bare Provider as RC4 callers pass it."""
    if isinstance(value, Provider):
        return OpenSSLBackend(value)
    if isinstance(value, Backend):
        return value
    raise TypeError("Expected a Protocol-Q backend")
