"""Pinned-peer, single-recipient Protocol L CMS transport for Protocol-Q."""
from pathlib import Path
import base64
import hashlib
import hmac
import os
import re
import ssl
import tempfile

from pyasn1.codec.der import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1_alt_modules import rfc5083, rfc5084, rfc5280, rfc5652, rfc9629

from .provider import ALGORITHM_NAMES, ORI_KEM, PROFILES, profile


class ProfileMismatch(ValueError):
    """The input is outside the supported delivery profile."""


def _require(condition, message="CMS message is outside the Protocol-Q profile"):
    if not condition:
        raise ProfileMismatch(message)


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


def _algorithm(identifier, oid, label=None):
    message = f"{label} does not match the suite" if label else "CMS message is outside the Protocol-Q profile"
    _require(str(identifier["algorithm"]) == oid and not identifier["parameters"].hasValue(), message)


def _suite_by(field, oid):
    """The single suite whose identifier for `field` is `oid`."""
    matches = [entry for entry in PROFILES.values() if getattr(entry, field) == oid]
    _require(len(matches) == 1)
    return matches[0]


def _check_outer(wire):
    """Validate the SignedData layer against the suite its signature algorithm names."""
    signed = _content(wire, rfc5652.id_signedData, rfc5652.SignedData())
    _require(len(signed["signerInfos"]) == 1)
    info = signed["signerInfos"][0]
    entry = _suite_by("signature_oid", str(info["signatureAlgorithm"]["algorithm"]))
    _algorithm(info["signatureAlgorithm"], entry.signature_oid)
    if entry.digest_oid is not None:
        # RFC 5754 §2 requires generators to omit SHA-2 parameters; accept only that form.
        _algorithm(info["digestAlgorithm"], entry.digest_oid, f"{entry.name} signed-attribute digest")
        _require([str(a["algorithm"]) for a in signed["digestAlgorithms"]] == [entry.digest_oid],
                 f"{entry.name} digest algorithm set does not match the suite")
    content = signed["encapContentInfo"]
    _require(content["eContentType"] == rfc5652.id_data and content["eContent"].hasValue())
    return entry


def _check_inner(wire):
    """Validate the AuthEnvelopedData layer against the suite its KEM names."""
    env = _content(wire, rfc5083.id_ct_authEnvelopedData, rfc5083.AuthEnvelopedData())
    recipients = env["recipientInfos"]
    _require(int(env["version"]) == 0 and len(recipients) == 1 and recipients[0].getName() == "ori")
    ori = recipients[0]["ori"]
    _require(str(ori["oriType"]) == ORI_KEM)
    kem = _der(ori["oriValue"].asOctets(), rfc9629.KEMRecipientInfo())
    _require(int(kem["version"]) == 0 and int(kem["kekLength"]) == 32)
    entry = _suite_by("kem_oid", str(kem["kem"]["algorithm"]))
    _algorithm(kem["kem"], entry.kem_oid)
    _algorithm(kem["kdf"], entry.kdf_oid, f"{entry.name} key derivation")
    _algorithm(kem["wrap"], entry.wrap_oid, f"{entry.name} key wrap")
    encrypted = env["authEncryptedContentInfo"]
    _require(encrypted["contentType"] == rfc5652.id_data and encrypted["encryptedContent"].hasValue())
    aes = encrypted["contentEncryptionAlgorithm"]
    _require(str(aes["algorithm"]) == entry.content_oid and aes["parameters"].hasValue())
    params = _der(aes["parameters"].asOctets(), rfc5084.GCMParameters())
    _require(len(params["aes-nonce"]) == 12 and int(params["aes-ICVlen"]) == 16 and len(env["mac"]) == 16)
    return entry


def _same_suite(outer, inner):
    if outer is not inner:
        raise ProfileMismatch(f"Mixed suite: {outer.signature} signature over {inner.kem} recipient")
    return outer


def _key_algorithm(provider, args):
    """SubjectPublicKeyInfo algorithm of a key or certificate, as printed by the provider."""
    pem = provider.run(args).decode("ascii")
    body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
    spki = _der(base64.b64decode(body), rfc5280.SubjectPublicKeyInfo())
    oid = str(spki["algorithm"]["algorithm"])
    return oid, ALGORITHM_NAMES.get(oid, oid)


def _check_keys(provider, entry, recipient_cert, sender_cert, sender_key):
    checks = (
        ("Recipient certificate", ["x509", "-in", recipient_cert, "-noout", "-pubkey"], entry.kem_oid),
        ("Sender certificate", ["x509", "-in", sender_cert, "-noout", "-pubkey"], entry.signature_oid),
        ("Sender key", ["pkey", "-in", sender_key, "-pubout"], entry.signature_oid),
    )
    for label, args, wanted in checks:
        oid, name = _key_algorithm(provider, args)
        if oid != wanted:
            raise ProfileMismatch(
                f"{label} is {name} but suite {entry.name} requires {ALGORITHM_NAMES[wanted]}")


def seal(provider, data, recipient_cert, sender_cert, sender_key, suite="v1"):
    entry = profile(suite)
    _check_keys(provider, entry, recipient_cert, sender_cert, sender_key)
    encrypted = provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                              "-aes256-wrap", "-recip", recipient_cert, *entry.recipient_options], data)
    _require(_check_inner(encrypted) is entry, "Provider produced a different suite")
    signed = provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap",
                           "-outform", "DER", "-signer", sender_cert, "-inkey", sender_key,
                           *entry.signing_options], encrypted)
    _require(_check_outer(signed) is entry, "Provider produced a different suite")
    return signed


def open_envelope(provider, wire, recipient_cert, sender_cert, recipient_key, min_suite=None):
    floor = profile(min_suite) if min_suite is not None else None
    outer = _check_outer(wire)
    if floor is not None and outer.rank < floor.rank:
        raise ProfileMismatch(f"Suite {outer.name} is below the required minimum {floor.name}")
    # Only the operator-supplied leaf is eligible. Embedded certificates confer no authority.
    encrypted = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                              "-certfile", sender_cert, "-noverify"], wire)
    _same_suite(outer, _check_inner(encrypted))
    return provider.run(["cms", "-decrypt", "-binary", "-inform", "DER", "-recip", recipient_cert,
                         "-inkey", recipient_key], encrypted)


def identify(wire):
    """Suite name of a signed envelope, from its structure alone. Performs no verification."""
    outer = _check_outer(wire)
    signed = _content(wire, rfc5652.id_signedData, rfc5652.SignedData())
    return _same_suite(outer, _check_inner(signed["encapContentInfo"]["eContent"].asOctets())).name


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
                 *, sender_sha256=None, recipient_sha256=None, suite="v1", min_suite=None):
    with source.open("rb") as stream:
        data = stream.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError("Input exceeds the 16 MiB in-memory delivery limit")
    key = private_key.resolve(strict=True)
    with tempfile.TemporaryDirectory() as folder:
        recipient = _snapshot_cert(recipient_cert, Path(folder) / "recipient.pem", recipient_sha256)
        sender = _snapshot_cert(sender_cert, Path(folder) / "sender.pem", sender_sha256)
        if action == "seal":
            result = seal(provider, data, recipient, sender, key, suite)
            if len(result) > 16 * 1024 * 1024:
                raise ValueError("Result exceeds the 16 MiB envelope limit")
        elif action == "open":
            result = open_envelope(provider, data, recipient, sender, key, min_suite)
            suite = identify(data)  # Same in-memory bytes that were just verified and opened.
        else:
            raise ValueError("Unknown delivery operation")
    # Stage only after every transport check succeeds. A link publishes without replacing an existing file.
    with tempfile.TemporaryDirectory(dir=output.parent) as td:
        staged = Path(td) / "result"
        with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(result)
        os.link(staged, output)
    return suite
