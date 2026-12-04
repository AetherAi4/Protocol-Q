"""Pinned-peer, single-recipient Protocol L CMS transport for Protocol-Q."""
from pathlib import Path
import hashlib
import hmac
import os
import re
import ssl
import tempfile

from pyasn1.codec.der import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1_alt_modules import rfc5083, rfc5084, rfc5652, rfc9629

from .provider import PRIMARY


class ProfileMismatch(ValueError):
    """The input is outside the supported delivery profile."""


def _require(condition):
    if not condition:
        raise ProfileMismatch("CMS message is outside the Protocol-Q profile")


def _der(data, spec):
    try:
        value, trailing = decoder.decode(data, asn1Spec=spec)
        _require(not trailing and encoder.encode(value) == data)
        return value
    except PyAsn1Error as exc:
        raise ProfileMismatch("Invalid CMS DER") from exc


def _content(wire, oid, spec):
    ci = _der(wire, rfc5652.ContentInfo())
    _require(ci["contentType"] == oid)
    return _der(ci["content"].asOctets(), spec)


def _algorithm(identifier, oid):
    _require(str(identifier["algorithm"]) == oid and not identifier["parameters"].hasValue())


def _check_outer(wire):
    signed = _content(wire, rfc5652.id_signedData, rfc5652.SignedData())
    _require(len(signed["signerInfos"]) == 1)
    _algorithm(signed["signerInfos"][0]["signatureAlgorithm"], PRIMARY.signature_oid)
    content = signed["encapContentInfo"]
    _require(content["eContentType"] == rfc5652.id_data and content["eContent"].hasValue())


def _check_inner(wire):
    env = _content(wire, rfc5083.id_ct_authEnvelopedData, rfc5083.AuthEnvelopedData())
    recipients = env["recipientInfos"]
    _require(int(env["version"]) == 0 and len(recipients) == 1 and recipients[0].getName() == "ori")
    ori = recipients[0]["ori"]
    _require(str(ori["oriType"]) == "1.2.840.113549.1.9.16.13.3")
    kem = _der(ori["oriValue"].asOctets(), rfc9629.KEMRecipientInfo())
    _require(int(kem["version"]) == 0 and int(kem["kekLength"]) == 32)
    _algorithm(kem["kem"], PRIMARY.recipient_oid)
    _algorithm(kem["kdf"], "1.2.840.113549.1.9.16.3.28")
    _algorithm(kem["wrap"], "2.16.840.1.101.3.4.1.45")
    encrypted = env["authEncryptedContentInfo"]
    _require(encrypted["contentType"] == rfc5652.id_data and encrypted["encryptedContent"].hasValue())
    aes = encrypted["contentEncryptionAlgorithm"]
    _require(str(aes["algorithm"]) == "2.16.840.1.101.3.4.1.46" and aes["parameters"].hasValue())
    params = _der(aes["parameters"].asOctets(), rfc5084.GCMParameters())
    _require(len(params["aes-nonce"]) == 12 and int(params["aes-ICVlen"]) == 16 and len(env["mac"]) == 16)


def seal(provider, data, recipient_cert, sender_cert, sender_key):
    encrypted = provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                              "-aes256-wrap", "-recip", recipient_cert, *PRIMARY.recipient_options], data)
    _check_inner(encrypted)
    signed = provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap",
                           "-outform", "DER", "-signer", sender_cert, "-inkey", sender_key], encrypted)
    _check_outer(signed)
    return signed


def open_envelope(provider, wire, recipient_cert, sender_cert, recipient_key):
    _check_outer(wire)
    # Only the operator-supplied leaf is eligible. Embedded certificates confer no authority.
    encrypted = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                              "-certfile", sender_cert, "-noverify"], wire)
    _check_inner(encrypted)
    return provider.run(["cms", "-decrypt", "-binary", "-inform", "DER", "-recip", recipient_cert,
                         "-inkey", recipient_key], encrypted)


def _snapshot_cert(source, destination, expected):
    with source.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536 or not re.fullmatch(
        rb"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*", data
    ):
        raise ValueError("Supply one authenticated PEM certificate per peer")
    if expected is not None:
        der = ssl.PEM_cert_to_DER_cert(data.strip().decode("ascii"))
        fingerprint = hashlib.sha256(der).hexdigest()
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", expected) or not hmac.compare_digest(fingerprint, expected.lower()):
            raise ValueError("Peer certificate fingerprint mismatch")
    destination.write_bytes(data)
    return destination


def deliver_file(provider, action, source, output, recipient_cert, sender_cert, private_key,
                 *, sender_sha256=None, recipient_sha256=None):
    with source.open("rb") as stream:
        data = stream.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError("Input exceeds the 16 MiB in-memory delivery limit")
    key = private_key.resolve(strict=True)
    with tempfile.TemporaryDirectory() as folder:
        recipient = _snapshot_cert(recipient_cert, Path(folder) / "recipient.pem", recipient_sha256)
        sender = _snapshot_cert(sender_cert, Path(folder) / "sender.pem", sender_sha256)
        if action == "seal":
            result = seal(provider, data, recipient, sender, key)
            if len(result) > 16 * 1024 * 1024:
                raise ValueError("Result exceeds the 16 MiB envelope limit")
        elif action == "open":
            result = open_envelope(provider, data, recipient, sender, key)
        else:
            raise ValueError("Unknown delivery operation")
    # Stage only after every transport check succeeds. A link publishes without replacing an existing file.
    with tempfile.TemporaryDirectory(dir=output.parent) as td:
        staged = Path(td) / "result"
        with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(result)
        os.link(staged, output)
