"""Shared helpers for NativeBackend tests."""
from pathlib import Path

from protocol_q.identity import keygen, single_cert
from protocol_q.identity import operation_files  # noqa: F401  (re-exported for tests)

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "rfc9936-appendix-c"
# REFERENCE values, RFC 9936 Appendix C.
RFC9936_SHARED_SECRET = bytes.fromhex("7DF12D412AE299A24FDE6D7C3BB8E3194C80AD3C733DCF2775E09FE8BEDB86D8")
RFC9936_KEK = bytes.fromhex("CF453A3E2BAE0A78701B8206C185A008")
RFC9936_KEM_OTHER_INFO = bytes.fromhex("3010300B0609608648016503040105020110")
RFC9936_SKI = bytes.fromhex("599788C37AED400EE405D1B2A3366AB17D824A51")
RFC9936_PLAINTEXT = b"Hello, world!"
RFC9936_SHA256 = "e514ca67fcf4cd89883fe6a7294e15c05baef6799d37ba900a92fbae7b4b21cf"


class Party:
    """One person's files, split the way deliver_file takes them."""

    def __init__(self, folder: Path, name: str, backend="native", provider=None, suite="v1"):
        folder.mkdir(parents=True, exist_ok=True)
        self.key, self.pem, self.fingerprint = keygen(name, folder, suite, backend, provider)
        self.sign_cert, self.sign_pin = single_cert(self.pem, "sign", folder)
        self.enc_cert, self.enc_pin = single_cert(self.pem, "decrypt", folder)
        self.sign_key = self._split(folder, "sign")
        self.dec_key = self._split(folder, "decrypt")

    def _split(self, folder, role):
        with operation_files(self.pem, self.key, role) as (_, key):
            out = folder / f"{role}.key"
            out.write_bytes(key.read_bytes())
            out.chmod(0o600)
            return out


def damaged(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])
