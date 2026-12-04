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
from pyasn1_alt_modules import rfc5083, rfc5084, rfc5280, rfc5652, rfc9629

from .provider import PRIMARY


ENVELOPE_LIMIT = 16 * 1024 * 1024
V2_FILE_LIMIT = ENVELOPE_LIMIT - 8192
_FRAME_MAGIC = b"PQFILE\x00\x02"
_SENDER_FIELD = b"\x01\x20"
_RECIPIENT_FIELD = b"\x02\x20"
_FRAME_HEADER_SIZE = 80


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


def _check_outer(wire, content_type=rfc5652.id_data):
    signed = _content(wire, rfc5652.id_signedData, rfc5652.SignedData())
    _require(len(signed["signerInfos"]) == 1)
    _algorithm(signed["signerInfos"][0]["signatureAlgorithm"], PRIMARY.signature_oid)
    if content_type == rfc5083.id_ct_authEnvelopedData:
        _require(int(signed["version"]) == 3 and signed["signerInfos"][0]["signedAttrs"].hasValue())
    content = signed["encapContentInfo"]
    _require(content["eContentType"] == content_type and content["eContent"].hasValue())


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
    return env


def _pack_frame(data, sender_pin, recipient_pin):
    return b"".join((_FRAME_MAGIC, _SENDER_FIELD, sender_pin, _RECIPIENT_FIELD, recipient_pin,
                     len(data).to_bytes(4, "big"), data))


def _unpack_frame(frame, sender_pin, recipient_pin):
    if (len(frame) < _FRAME_HEADER_SIZE or frame[:8] != _FRAME_MAGIC
            or frame[8:10] != _SENDER_FIELD or frame[42:44] != _RECIPIENT_FIELD):
        raise ProfileMismatch("Malformed Protocol-Q v2 identity frame")
    size = int.from_bytes(frame[76:80], "big")
    if size > V2_FILE_LIMIT or len(frame) != _FRAME_HEADER_SIZE + size:
        raise ProfileMismatch("Invalid Protocol-Q v2 file length")
    if not hmac.compare_digest(frame[10:42], sender_pin):
        raise ProfileMismatch("Protected sender fingerprint mismatch")
    if not hmac.compare_digest(frame[44:76], recipient_pin):
        raise ProfileMismatch("Protected recipient fingerprint mismatch")
    return frame[_FRAME_HEADER_SIZE:]


def _seal_cms(provider, data, recipient_cert, sender_cert, sender_key, *, v2):
    encrypted = provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                              "-aes256-wrap", "-recip", recipient_cert, *PRIMARY.recipient_options], data)
    envelope = _check_inner(encrypted)
    content_type = rfc5652.id_data
    options = []
    if v2:
        content_type = rfc5083.id_ct_authEnvelopedData
        options = ["-econtent_type", str(content_type)]
        encrypted = encoder.encode(envelope)
    signed = provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap",
                           "-outform", "DER", "-signer", sender_cert, "-inkey", sender_key, *options], encrypted)
    _check_outer(signed, content_type)
    return signed


def seal(provider, data, recipient_cert, sender_cert, sender_key):
    return _seal_cms(provider, data, recipient_cert, sender_cert, sender_key, v2=False)


def _open_cms(provider, wire, recipient_cert, sender_cert, recipient_key, *, v2):
    content_type = rfc5083.id_ct_authEnvelopedData if v2 else rfc5652.id_data
    _check_outer(wire, content_type)
    # Only the operator-supplied leaf is eligible. Embedded certificates confer no authority.
    encrypted = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                              "-certfile", sender_cert, "-noverify"], wire)
    if v2:
        # OpenSSL decrypts a CMS ContentInfo. The v2 signature covers the contained value.
        ci = rfc5652.ContentInfo()
        ci["contentType"] = content_type
        ci["content"] = encrypted
        encrypted = encoder.encode(ci)
    _check_inner(encrypted)
    return provider.run(["cms", "-decrypt", "-binary", "-inform", "DER", "-recip", recipient_cert,
                         "-inkey", recipient_key], encrypted)


def open_envelope(provider, wire, recipient_cert, sender_cert, recipient_key):
    return _open_cms(provider, wire, recipient_cert, sender_cert, recipient_key, v2=False)


def _snapshot_cert(source, destination, expected, *, strict_der=False):
    with source.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536 or not re.fullmatch(
        rb"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*", data
    ):
        raise ValueError("Supply one authenticated PEM certificate per peer")
    if expected is not None:
        der = ssl.PEM_cert_to_DER_cert(data.strip().decode("ascii"))
        if strict_der:
            _der(der, rfc5280.Certificate())
        fingerprint = hashlib.sha256(der).hexdigest()
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", expected) or not hmac.compare_digest(fingerprint, expected.lower()):
            raise ValueError("Peer certificate fingerprint mismatch")
    destination.write_bytes(data)
    return destination


def deliver_file(provider, action, source, output, recipient_cert, sender_cert, private_key,
                 *, sender_sha256=None, recipient_sha256=None, profile="v1"):
    if profile not in ("v1", "v2") or action not in ("seal", "open"):
        raise ValueError("Unknown delivery operation or profile")
    v2 = profile == "v2"
    if v2 and (sender_sha256 is None or recipient_sha256 is None):
        raise ValueError("Protocol-Q v2 requires both peer certificate pins")

    limit = V2_FILE_LIMIT if v2 and action == "seal" else ENVELOPE_LIMIT
    with source.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        if v2:
            raise ValueError(f"Input exceeds the Protocol-Q v2 {limit}-byte limit")
        raise ValueError("Input exceeds the 16 MiB in-memory delivery limit")
    key = private_key.resolve(strict=True)
    with tempfile.TemporaryDirectory() as folder:
        recipient = _snapshot_cert(recipient_cert, Path(folder) / "recipient.pem", recipient_sha256, strict_der=v2)
        sender = _snapshot_cert(sender_cert, Path(folder) / "sender.pem", sender_sha256, strict_der=v2)
        if v2:
            sender_pin, recipient_pin = bytes.fromhex(sender_sha256), bytes.fromhex(recipient_sha256)
        if action == "seal":
            if v2:
                data = _pack_frame(data, sender_pin, recipient_pin)
            result = _seal_cms(provider, data, recipient, sender, key, v2=v2)
            if len(result) > ENVELOPE_LIMIT:
                raise ValueError("Result exceeds the 16 MiB envelope limit")
        else:
            result = _open_cms(provider, data, recipient, sender, key, v2=v2)
            if v2:
                result = _unpack_frame(result, sender_pin, recipient_pin)
    # Stage only after every transport check succeeds. A link publishes without replacing an existing file.
    with tempfile.TemporaryDirectory(dir=output.parent) as td:
        staged = Path(td) / "result"
        with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(result)
        os.link(staged, output)
