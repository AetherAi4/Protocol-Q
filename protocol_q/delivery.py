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

from . import psk as psk_layer
from .backend import as_backend
from .custody import ProtectedIdentity, ProtectedPSK
from .provider import ALGORITHM_NAMES, ORI_KEM, PROFILES, profile


ENVELOPE_LIMIT = 16 * 1024 * 1024
V2_FILE_LIMIT = ENVELOPE_LIMIT - 8192
_FRAME_MAGIC = b"PQFILE\x00\x02"
# Same frame, carrying a pre-shared key layer instead of the bare file. The marker sits inside
# the AEAD, so nobody in transit can add or remove it, and older readers refuse it.
_FRAME_MAGIC_PSK = b"PQFILE\x00\x03"
_SENDER_FIELD = b"\x01\x20"
_RECIPIENT_FIELD = b"\x02\x20"
_FRAME_HEADER_SIZE = 80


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
    except (PyAsn1Error, OverflowError) as exc:
        # pyasn1 raises OverflowError for a DER length wider than the platform index (fuzz finding).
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


def _check_outer(wire, content_type=rfc5652.id_data):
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
    # RFC 5652 sections 5.1 and 5.3. Neither version field is under the signature, so an
    # engine that ignores them would open an envelope altered in transit.
    sid = info["sid"].getName()
    _require(int(info["version"]) == {"issuerAndSerialNumber": 1, "subjectKeyIdentifier": 3}[sid],
             "SignerInfo version does not match its signer identifier")
    expected = 3 if (sid == "subjectKeyIdentifier" or content_type != rfc5652.id_data) else 1
    _require(int(signed["version"]) == expected, "SignedData version does not match its contents")
    _require(not signed["crls"].hasValue(), "CRLs are not used by this profile")
    if content_type == rfc5083.id_ct_authEnvelopedData:
        _require(info["signedAttrs"].hasValue())
    content = signed["encapContentInfo"]
    _require(content["eContentType"] == content_type and content["eContent"].hasValue())
    return entry


def _check_inner(wire, outer):
    """Validate the AuthEnvelopedData layer against `outer`, the suite the signature names.
    Suites may share a KEM, so the recipient half alone does not name a suite."""
    env = _content(wire, rfc5083.id_ct_authEnvelopedData, rfc5083.AuthEnvelopedData())
    recipients = env["recipientInfos"]
    _require(int(env["version"]) == 0 and len(recipients) == 1 and recipients[0].getName() == "ori")
    ori = recipients[0]["ori"]
    _require(str(ori["oriType"]) == ORI_KEM)
    kem = _der(ori["oriValue"].asOctets(), rfc9629.KEMRecipientInfo())
    _require(int(kem["version"]) == 0 and int(kem["kekLength"]) == 32)
    found = str(kem["kem"]["algorithm"])
    candidates = [entry for entry in PROFILES.values() if entry.kem_oid == found]
    _require(candidates)
    # Check against the signature's suite when its KEM matches. Otherwise check the recipient
    # half on its own terms and let _same_suite refuse the pairing.
    entry = outer if outer in candidates else candidates[0]
    _algorithm(kem["kem"], entry.kem_oid)
    _algorithm(kem["kdf"], entry.kdf_oid, f"{entry.name} key derivation")
    _algorithm(kem["wrap"], entry.wrap_oid, f"{entry.name} key wrap")
    encrypted = env["authEncryptedContentInfo"]
    _require(encrypted["contentType"] == rfc5652.id_data and encrypted["encryptedContent"].hasValue())
    aes = encrypted["contentEncryptionAlgorithm"]
    _require(str(aes["algorithm"]) == entry.content_oid and aes["parameters"].hasValue())
    params = _der(aes["parameters"].asOctets(), rfc5084.GCMParameters())
    _require(len(params["aes-nonce"]) == 12 and int(params["aes-ICVlen"]) == 16 and len(env["mac"]) == 16)
    return entry, env


def _same_suite(outer, inner):
    if outer is not inner:
        raise ProfileMismatch(f"Mixed suite: {outer.signature} signature over {inner.kem} recipient")
    return outer


def _engine_can(backend, entry):
    if backend.name not in entry.engines:
        raise ProfileMismatch(f"Suite {entry.name} needs --backend {entry.engines[0]}: the "
                              f"{backend.name} engine cannot check {entry.signature} signatures yet")


def _key_algorithm(backend, path, kind):
    """SubjectPublicKeyInfo algorithm of a key or certificate, as the backend reads it."""
    spki = _der(backend.public_key_der(path, kind), rfc5280.SubjectPublicKeyInfo())
    oid = str(spki["algorithm"]["algorithm"])
    return oid, ALGORITHM_NAMES.get(oid, oid)


def _check_keys(backend, entry, recipient_cert, sender_cert, sender_key):
    checks = (
        ("Recipient certificate", recipient_cert, "cert", entry.kem_oid),
        ("Sender certificate", sender_cert, "cert", entry.signature_oid),
        ("Sender key", sender_key, "key", entry.signature_oid),
    )
    for label, path, kind, wanted in checks:
        oid, name = _key_algorithm(backend, path, kind)
        if oid != wanted:
            raise ProfileMismatch(
                f"{label} is {name} but suite {entry.name} requires {ALGORITHM_NAMES[wanted]}")


def _pack_frame(data, sender_pin, recipient_pin, magic=_FRAME_MAGIC):
    return b"".join((magic, _SENDER_FIELD, sender_pin, _RECIPIENT_FIELD, recipient_pin,
                     len(data).to_bytes(4, "big"), data))


def _unpack_frame(frame, sender_pin, recipient_pin):
    """Return (contents, layered). `layered` says the contents are a pre-shared key layer."""
    if (len(frame) < _FRAME_HEADER_SIZE or frame[:8] not in (_FRAME_MAGIC, _FRAME_MAGIC_PSK)
            or frame[8:10] != _SENDER_FIELD or frame[42:44] != _RECIPIENT_FIELD):
        raise ProfileMismatch("Malformed Protocol-Q v2 identity frame")
    size = int.from_bytes(frame[76:80], "big")
    if size > V2_FILE_LIMIT or len(frame) != _FRAME_HEADER_SIZE + size:
        raise ProfileMismatch("Invalid Protocol-Q v2 file length")
    if not hmac.compare_digest(frame[10:42], sender_pin):
        raise ProfileMismatch("Protected sender fingerprint mismatch")
    if not hmac.compare_digest(frame[44:76], recipient_pin):
        raise ProfileMismatch("Protected recipient fingerprint mismatch")
    return frame[_FRAME_HEADER_SIZE:], frame[:8] == _FRAME_MAGIC_PSK


def _inner_wire(content, v2):
    """The CMS ContentInfo OpenSSL decrypts. In v2 the signature covers the bare value."""
    if not v2:
        return content
    ci = rfc5652.ContentInfo()
    ci["contentType"] = rfc5083.id_ct_authEnvelopedData
    ci["content"] = content
    return encoder.encode(ci)


def _operation_key(key, leaf, *, signing):
    if not isinstance(key, ProtectedIdentity):
        return key
    return key._operation_key(leaf, signing=signing)


def _psk_bytes(key):
    return key._load() if isinstance(key, ProtectedPSK) else key


def _seal_cms(backend, data, recipient_cert, sender_cert, sender_key, *, v2, suite="v1"):
    backend = as_backend(backend)
    entry = profile(suite)
    _engine_can(backend, entry)
    sender_key = _operation_key(sender_key, sender_cert, signing=True)
    _check_keys(backend, entry, recipient_cert, sender_cert, sender_key)
    encrypted = backend.encrypt_cms(data, recipient_cert, entry)
    inner, envelope = _check_inner(encrypted, entry)
    _require(inner is entry, "Backend produced a different suite")
    content_type = rfc5652.id_data
    econtent_type = None
    if v2:
        content_type = rfc5083.id_ct_authEnvelopedData
        econtent_type = str(content_type)
        encrypted = encoder.encode(envelope)
    signed = backend.sign_cms(encrypted, sender_cert, sender_key, entry, econtent_type)
    _require(_check_outer(signed, content_type) is entry, "Backend produced a different suite")
    return signed


def seal(backend, data, recipient_cert, sender_cert, sender_key, suite="v1"):
    _require(not isinstance(sender_key, ProtectedIdentity), "Use pinned delivery for protected identities")
    return _seal_cms(backend, data, recipient_cert, sender_cert, sender_key, v2=False, suite=suite)


def _open_cms(backend, wire, recipient_cert, sender_cert, recipient_key, *, v2, min_suite=None):
    backend = as_backend(backend)
    floor = profile(min_suite) if min_suite is not None else None
    content_type = rfc5083.id_ct_authEnvelopedData if v2 else rfc5652.id_data
    outer = _check_outer(wire, content_type)
    if floor is not None and outer.rank < floor.rank:
        raise ProfileMismatch(f"Suite {outer.name} is below the required minimum {floor.name}")
    _engine_can(backend, outer)
    encrypted = backend.verify_cms(wire, sender_cert)
    encrypted = _inner_wire(encrypted, v2)
    _same_suite(outer, _check_inner(encrypted, outer)[0])
    recipient_key = _operation_key(recipient_key, recipient_cert, signing=False)
    return backend.decrypt_cms(encrypted, recipient_cert, recipient_key)


def open_envelope(backend, wire, recipient_cert, sender_cert, recipient_key, min_suite=None):
    _require(not isinstance(recipient_key, ProtectedIdentity), "Use pinned delivery for protected identities")
    return _open_cms(backend, wire, recipient_cert, sender_cert, recipient_key, v2=False,
                     min_suite=min_suite)


def identify(wire, *, v2=False):
    """Suite name of a signed envelope, from its structure alone. Performs no verification."""
    outer = _check_outer(wire, rfc5083.id_ct_authEnvelopedData if v2 else rfc5652.id_data)
    signed = _content(wire, rfc5652.id_signedData, rfc5652.SignedData())
    content = signed["encapContentInfo"]["eContent"].asOctets()
    return _same_suite(outer, _check_inner(_inner_wire(content, v2), outer)[0]).name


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


def deliver_file(backend, action, source, output, recipient_cert, sender_cert, private_key,
                 *, sender_sha256=None, recipient_sha256=None, profile="v1", suite="v1",
                 min_suite=None, psk=None):
    """Seal or open one file. `profile` is the wire layout (v1 or v2); `suite` is the
    algorithm set. `psk` adds or requires the pre-shared key layer (v2 layout only).
    Returns the suite name of the envelope handled."""
    result, suite = _deliver_payload(
        backend, action, source, recipient_cert, sender_cert, private_key,
        sender_sha256=sender_sha256, recipient_sha256=recipient_sha256,
        profile=profile, suite=suite, min_suite=min_suite, psk=psk)
    # Stage only after every transport check succeeds. A link publishes without replacing an existing file.
    with tempfile.TemporaryDirectory(dir=output.parent) as td:
        staged = Path(td) / "result"
        with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(result)
        os.link(staged, output)
    return suite


def _deliver_payload(backend, action, source: Path | bytes, recipient_cert, sender_cert,
                     private_key, *, sender_sha256, recipient_sha256, profile,
                     suite="v1", min_suite=None, psk=None) -> tuple[bytes, str]:
    """Apply identical limits, pin checks and CMS policy before either form of publication."""
    if profile not in ("v1", "v2") or action not in ("seal", "open"):
        raise ValueError("Unknown delivery operation or profile")
    v2 = profile == "v2"
    if v2 and (sender_sha256 is None or recipient_sha256 is None):
        raise ValueError("Protocol-Q v2 requires both peer certificate pins")

    if psk is not None and not v2:
        raise ValueError("The pre-shared key layer needs the v2 layout (--profile v2)")
    limit = V2_FILE_LIMIT if v2 and action == "seal" else ENVELOPE_LIMIT
    if psk is not None and action == "seal":
        limit -= psk_layer.OVERHEAD
    if isinstance(source, bytes):
        data = source
    else:
        with source.open("rb") as stream:
            data = stream.read(limit + 1)
    if len(data) > limit:
        if v2:
            raise ValueError(f"Input exceeds the Protocol-Q v2 {limit}-byte limit")
        raise ValueError("Input exceeds the 16 MiB in-memory delivery limit")
    if isinstance(private_key, ProtectedIdentity):
        from .native import NativeBackend
        _require(type(backend) is NativeBackend, "Protected identities require the native backend")
        _require(sender_sha256 is not None and recipient_sha256 is not None,
                 "Protected identities require both certificate pins")
        key = private_key
    else:
        key = private_key.resolve(strict=True)
    with tempfile.TemporaryDirectory() as folder:
        recipient = _snapshot_cert(recipient_cert, Path(folder) / "recipient.pem", recipient_sha256, strict_der=v2)
        sender = _snapshot_cert(sender_cert, Path(folder) / "sender.pem", sender_sha256, strict_der=v2)
        if v2:
            sender_pin, recipient_pin = bytes.fromhex(sender_sha256), bytes.fromhex(recipient_sha256)
        if action == "seal":
            if psk is not None:
                data = _pack_frame(psk_layer.wrap(_psk_bytes(psk), data, sender_pin, recipient_pin),
                                   sender_pin, recipient_pin, _FRAME_MAGIC_PSK)
            elif v2:
                data = _pack_frame(data, sender_pin, recipient_pin)
            result = _seal_cms(backend, data, recipient, sender, key, v2=v2, suite=suite)
            if len(result) > ENVELOPE_LIMIT:
                raise ValueError("Result exceeds the 16 MiB envelope limit")
        else:
            result = _open_cms(backend, data, recipient, sender, key, v2=v2, min_suite=min_suite)
            suite = identify(data, v2=v2)  # Same in-memory bytes that were just verified and opened.
            if v2:
                result, layered = _unpack_frame(result, sender_pin, recipient_pin)
                # Both directions refuse: a missing key cannot open a layered file, and a file
                # sealed without the layer is not passed off as one that had it.
                if layered and psk is None:
                    raise ProfileMismatch("This envelope has a pre-shared key layer; pass --psk-file")
                if psk is not None and not layered:
                    raise ProfileMismatch("This envelope has no pre-shared key layer; refusing to "
                                          "open it as if it had one")
                if layered:
                    result = psk_layer.unwrap(_psk_bytes(psk), result, sender_pin, recipient_pin)
    return result, suite
