"""Protocol-Q CMS without an OpenSSL executable. PREVIEW: not qualified.

Every primitive comes from the `cryptography` package. This module only builds and parses the
CMS structures, following RFC 5652 (CMS), RFC 5083/5084 (AuthEnvelopedData, AES-GCM),
RFC 9629 (KEMRecipientInfo), RFC 9936 (ML-KEM in CMS) and RFC 9882 (ML-DSA in CMS).
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import datetime
import os
import re
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from .provider import PROFILES
from pyasn1.codec.der import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import tag, univ, useful
from pyasn1_alt_modules import rfc5083, rfc5084, rfc5280, rfc5652, rfc5958, rfc9629

# Object identifiers. Each one is checked against the RFC that defines it.
ML_KEM = {"2.16.840.1.101.3.4.4.1": ("ML-KEM-512", None),
          "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", mlkem.MLKEM768PrivateKey),
          "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)}
ML_DSA = {"2.16.840.1.101.3.4.3.17": ("ML-DSA-44", mldsa.MLDSA44PrivateKey),
          "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
          "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", mldsa.MLDSA87PrivateKey)}
HKDF_OIDS = {"1.2.840.113549.1.9.16.3.28": hashes.SHA256,   # RFC 8619
             "1.2.840.113549.1.9.16.3.29": hashes.SHA384,
             "1.2.840.113549.1.9.16.3.30": hashes.SHA512}
WRAP_OIDS = {"2.16.840.1.101.3.4.1.5": 16, "2.16.840.1.101.3.4.1.25": 24,   # RFC 3565
             "2.16.840.1.101.3.4.1.45": 32}
GCM_OIDS = {"2.16.840.1.101.3.4.1.6": 16, "2.16.840.1.101.3.4.1.26": 24,    # RFC 5084
            "2.16.840.1.101.3.4.1.46": 32}
SHAKE256 = "2.16.840.1.101.3.4.2.12"
DIGESTS = {"2.16.840.1.101.3.4.2.2": lambda: hashes.SHA384(),
           "2.16.840.1.101.3.4.2.3": lambda: hashes.SHA512(),
           SHAKE256: lambda: hashes.SHAKE256(64)}   # RFC 8702: 512-bit output in CMS
# RFC 9882 section 3.3: the digest must offer at least the collision strength of the ML-DSA level.
ALLOWED_DIGESTS = {"ML-DSA-44": {"2.16.840.1.101.3.4.2.1", *DIGESTS},
                   "ML-DSA-65": set(DIGESTS),
                   "ML-DSA-87": {"2.16.840.1.101.3.4.2.3", SHAKE256}}
DIGESTS["2.16.840.1.101.3.4.2.1"] = lambda: hashes.SHA256()
ID_ORI_KEM = "1.2.840.113549.1.9.16.13.3"
ID_CONTENT_TYPE = rfc5652.id_contentType
ID_MESSAGE_DIGEST = rfc5652.id_messageDigest
ID_SIGNING_TIME = rfc5652.id_signingTime

# Defaults for what this backend produces: the Protocol-Q v1 profile.
SEAL_HKDF = "1.2.840.113549.1.9.16.3.28"
SEAL_WRAP = "2.16.840.1.101.3.4.1.45"
SEAL_GCM = "2.16.840.1.101.3.4.1.46"


class NativeRefusal(ValueError):
    """The native backend refused the input. Raised for every malformed or unauthenticated case."""


# Exceptions that a hostile envelope or key file can provoke inside parsing and primitives.
_INPUT_ERRORS = (PyAsn1Error, InvalidSignature, InvalidTag, InvalidUnwrap, UnsupportedAlgorithm,
                 ValueError, KeyError, IndexError, UnicodeError, OverflowError)


def _refuse(message="CMS message refused by the native backend"):
    raise NativeRefusal(message)


def _need(condition, message=None):
    if not condition:
        _refuse(message or "CMS message refused by the native backend")


def _decode(data, spec):
    value, trailing = decoder.decode(bytes(data), asn1Spec=spec)
    _need(not trailing and encoder.encode(value) == bytes(data), "Invalid DER")
    return value


def _algorithm(oid, parameters=None):
    identifier = rfc5280.AlgorithmIdentifier()
    identifier["algorithm"] = univ.ObjectIdentifier(oid)
    if parameters is not None:
        identifier["parameters"] = univ.Any(parameters)
    return identifier


def _no_parameters(identifier):
    _need(not identifier["parameters"].hasValue(), "Unexpected algorithm parameters")
    return str(identifier["algorithm"])


# ---------------------------------------------------------------- certificates and keys

class Certificate:
    """One certificate from a file, with the fields CMS identifiers are matched against."""

    def __init__(self, der: bytes):
        self.der = der
        self.cert = x509.load_der_x509_certificate(der)
        parsed = _decode(der, rfc5280.Certificate())["tbsCertificate"]
        self.issuer_der = encoder.encode(parsed["issuer"])
        self.serial = int(parsed["serialNumber"])
        self.algorithm = str(parsed["subjectPublicKeyInfo"]["algorithm"]["algorithm"])
        try:
            self.ski = self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        except x509.ExtensionNotFound:
            self.ski = None

    @classmethod
    def from_file(cls, path: Path):
        data = Path(path).read_bytes()
        blocks = re.findall(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", data)
        _need(len(blocks) == 1, "Supply exactly one PEM certificate")
        return cls(ssl.PEM_cert_to_DER_cert(blocks[0].decode("ascii")))

    def public_key(self):
        return self.cert.public_key()

    def matches(self, identifier) -> bool:
        """SignerIdentifier / RecipientIdentifier match against this certificate."""
        kind = identifier.getName()
        if kind == "issuerAndSerialNumber":
            ias = identifier[kind]
            return encoder.encode(ias["issuer"]) == self.issuer_der and int(ias["serialNumber"]) == self.serial
        if kind in ("subjectKeyIdentifier", "rKeyId"):
            return self.ski is not None and bytes(identifier[kind]) == self.ski
        return False

    def issuer_and_serial(self, spec):
        ias = spec
        ias["issuer"] = _decode(self.issuer_der, rfc5280.Name())
        ias["serialNumber"] = self.serial
        return ias


@dataclass(frozen=True, repr=False)
class _OperationKey:
    """One validated native key, held for one delivery only."""
    name: str
    key: object


def load_private_key(path: Path | _OperationKey, family: dict):
    """Load one PKCS#8 ML-KEM or ML-DSA private key. Seed-only and seed+expanded forms are accepted."""
    if isinstance(path, _OperationKey):
        _need(any(name == path.name and cls is not None and isinstance(path.key, cls)
                  for name, cls in family.values()), "Key does not match the operation")
        return path.name, path.key
    return _parse_private_key(Path(path).read_bytes(), family)


def _parse_private_key(data: bytes, family: dict):
    blocks = re.findall(rb"-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----", data)
    _need(len(blocks) == 1, "Supply exactly one unencrypted PEM private key")
    der = base64.b64decode(b"".join(blocks[0].split()), validate=True)
    info = _decode(der, rfc5958.OneAsymmetricKey())
    oid = _no_parameters(info["privateKeyAlgorithm"])
    _need(oid in family, "Private key is not of the expected type")
    name, cls = family[oid]
    if cls is None:
        _refuse(f"{name} is not available in the installed cryptography package")
    inner = bytes(info["privateKey"])
    # RFC 9935 / RFC 9881 private key CHOICE: seed [0], expandedKey OCTET STRING, or both SEQUENCE.
    if inner[:1] == b"\x80":
        seed = bytes(_decode(inner, univ.OctetString().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0))))
        expanded = None
    elif inner[:1] == b"\x30":
        both, rest = decoder.decode(inner)
        _need(not rest and encoder.encode(both) == inner and len(both) == 2, "Invalid private key")
        seed, expanded = bytes(both[0]), bytes(both[1])
    else:
        _refuse("Expanded-only private keys are not supported; regenerate the key with a seed")
    key = cls.from_seed_bytes(seed)
    if expanded is not None:
        _check_expanded(name, key, expanded)
    return name, key


def _private_key_oid(data: bytes) -> str:
    blocks = re.findall(rb"-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----", data)
    _need(len(blocks) == 1, "Supply exactly one unencrypted PEM private key")
    der = base64.b64decode(b"".join(blocks[0].split()), validate=True)
    return _no_parameters(_decode(der, rfc5958.OneAsymmetricKey())["privateKeyAlgorithm"])


def _check_expanded(name, key, expanded):
    """Refuse a seed+expanded key whose two halves disagree, without re-deriving the expansion."""
    public = key.public_key().public_bytes_raw()
    if name.startswith("ML-KEM"):
        k = {"ML-KEM-768": 3, "ML-KEM-1024": 4}[name]
        # FIPS 203: dk = dkPKE (384k) || ek || H(ek) || z
        _need(expanded[384 * k: 384 * k + len(public)] == public, "Private key halves disagree")
    else:
        # FIPS 204: sk = rho || K || tr || ..., with tr = SHAKE256(pk, 64 bytes)
        digest = hashes.Hash(hashes.SHAKE256(64))
        digest.update(public)
        _need(expanded[:32] == public[:32] and expanded[64:128] == digest.finalize(),
              "Private key halves disagree")


def _cert_algorithm(cert: Certificate, family):
    _need(cert.algorithm in family, "Certificate key type does not match the operation")
    return family[cert.algorithm][0]


# ---------------------------------------------------------------- RFC 9629 / 9936 recipient

def _kem_info(wrap_oid, kek_length, ukm=None):
    info = rfc9629.CMSORIforKEMOtherInfo()
    info["wrap"] = _algorithm(wrap_oid)
    info["kekLength"] = kek_length
    if ukm is not None:
        info["ukm"] = info["ukm"].clone(ukm)
    return encoder.encode(info)


def _derive_kek(kdf_oid, shared_secret, wrap_oid, kek_length, ukm=None):
    # RFC 9629 section 5: KEK = KDF(IKM = ss, L = kekLength, info = CMSORIforKEMOtherInfo); HKDF salt absent.
    return HKDF(algorithm=HKDF_OIDS[kdf_oid](), length=kek_length, salt=None,
                info=_kem_info(wrap_oid, kek_length, ukm)).derive(shared_secret)


def _attributes_aad(attributes) -> bytes:
    # RFC 5083 section 2.2: AAD is the DER of authAttrs with the EXPLICIT SET OF tag.
    if not attributes.hasValue():
        return b""
    encoded = encoder.encode(attributes)
    _need(encoded[:1] == b"\xa1", "Invalid authenticated attributes")
    return b"\x31" + encoded[1:]


def open_auth_enveloped(wire: bytes, select_recipient, decapsulate) -> bytes:
    """Open AuthEnvelopedData. `select_recipient(rid)` says whether a KEMRecipientInfo is ours and
    `decapsulate(kem_name, kemct)` returns the shared secret. Split out so the RFC 9936 reference
    vector can be checked layer by layer."""
    info = _decode(wire, rfc5652.ContentInfo())
    _need(info["contentType"] == rfc5083.id_ct_authEnvelopedData, "Not AuthEnvelopedData")
    env = _decode(info["content"], rfc5083.AuthEnvelopedData())
    _need(int(env["version"]) == 0, "Unsupported AuthEnvelopedData version")
    chosen = []
    for recipient in env["recipientInfos"]:
        if recipient.getName() != "ori" or str(recipient["ori"]["oriType"]) != ID_ORI_KEM:
            continue
        kemri = _decode(recipient["ori"]["oriValue"], rfc9629.KEMRecipientInfo())
        if select_recipient(kemri["rid"]):
            chosen.append(kemri)
    _need(len(chosen) == 1, "No single KEM recipient matches the supplied certificate")
    kemri = chosen[0]
    _need(int(kemri["version"]) == 0, "Unsupported KEMRecipientInfo version")
    kem_oid = _no_parameters(kemri["kem"])
    _need(kem_oid in ML_KEM, "Unsupported KEM")
    kdf_oid = _no_parameters(kemri["kdf"])
    _need(kdf_oid in HKDF_OIDS, "Unsupported KDF")
    wrap_oid = _no_parameters(kemri["wrap"])
    _need(wrap_oid in WRAP_OIDS and int(kemri["kekLength"]) == WRAP_OIDS[wrap_oid],
          "Key-wrap algorithm and kekLength disagree")
    ukm = bytes(kemri["ukm"]) if kemri["ukm"].hasValue() else None
    secret = decapsulate(ML_KEM[kem_oid][0], bytes(kemri["kemct"]))
    kek = _derive_kek(kdf_oid, secret, wrap_oid, WRAP_OIDS[wrap_oid], ukm)
    cek = aes_key_unwrap(kek, bytes(kemri["encryptedKey"]))
    content = env["authEncryptedContentInfo"]
    _need(content["contentType"] == rfc5652.id_data, "Only id-data content is supported")
    aes = content["contentEncryptionAlgorithm"]
    _need(str(aes["algorithm"]) in GCM_OIDS and aes["parameters"].hasValue(), "Unsupported content encryption")
    _need(len(cek) == GCM_OIDS[str(aes["algorithm"])], "Content key length does not match the cipher")
    params = _decode(aes["parameters"], rfc5084.GCMParameters())
    nonce, mac = bytes(params["aes-nonce"]), bytes(env["mac"])
    # cryptography's AESGCM verifies 16-byte tags only; shorter RFC 5084 tags are refused.
    _need(len(nonce) == 12 and int(params["aes-ICVlen"]) == 16 and len(mac) == 16, "Unsupported GCM parameters")
    _need(content["encryptedContent"].hasValue(), "Detached content is not supported")
    return AESGCM(cek).decrypt(nonce, bytes(content["encryptedContent"]) + mac,
                               _attributes_aad(env["authAttrs"]))


def seal_auth_enveloped(data: bytes, recipient: Certificate, kdf_oid: str = SEAL_HKDF) -> bytes:
    kem_name = _cert_algorithm(recipient, ML_KEM)
    _need(kdf_oid in HKDF_OIDS, "Unsupported key derivation")
    secret, kemct = recipient.public_key().encapsulate()
    kek_length = WRAP_OIDS[SEAL_WRAP]
    kek = _derive_kek(kdf_oid, secret, SEAL_WRAP, kek_length)
    cek = AESGCM.generate_key(bit_length=8 * GCM_OIDS[SEAL_GCM])
    nonce = os.urandom(12)
    sealed = AESGCM(cek).encrypt(nonce, data, b"")
    ciphertext, mac = sealed[:-16], sealed[-16:]

    kemri = rfc9629.KEMRecipientInfo()
    kemri["version"] = 0
    recipient.issuer_and_serial(kemri["rid"]["issuerAndSerialNumber"])
    kemri["kem"] = _algorithm(recipient.algorithm)
    kemri["kemct"] = kemct
    kemri["kdf"] = _algorithm(kdf_oid)
    kemri["kekLength"] = kek_length
    kemri["wrap"] = _algorithm(SEAL_WRAP)
    kemri["encryptedKey"] = aes_key_wrap(kek, cek)
    _need(kem_name.startswith("ML-KEM"))

    gcm = rfc5084.GCMParameters()
    gcm["aes-nonce"] = nonce
    gcm["aes-ICVlen"] = 16
    env = rfc5083.AuthEnvelopedData()
    env["version"] = 0
    ri = env["recipientInfos"][0]
    ri["ori"]["oriType"] = univ.ObjectIdentifier(ID_ORI_KEM)
    ri["ori"]["oriValue"] = encoder.encode(kemri)
    aeci = env["authEncryptedContentInfo"]
    aeci["contentType"] = rfc5652.id_data
    aeci["contentEncryptionAlgorithm"] = _algorithm(SEAL_GCM, encoder.encode(gcm))
    aeci["encryptedContent"] = aeci["encryptedContent"].clone(ciphertext)
    env["mac"] = mac
    return _content_info(rfc5083.id_ct_authEnvelopedData, env)


def _content_info(oid, value):
    info = rfc5652.ContentInfo()
    info["contentType"] = oid
    info["content"] = encoder.encode(value)
    return encoder.encode(info)


# ---------------------------------------------------------------- RFC 9882 SignedData

def _signed_attrs_input(attrs) -> bytes:
    # RFC 5652 section 5.4: sign the DER of signedAttrs with the EXPLICIT SET OF tag.
    encoded = encoder.encode(attrs)
    _need(encoded[:1] == b"\xa0", "Invalid signed attributes")
    return b"\x31" + encoded[1:]


def _digest(oid, data):
    h = hashes.Hash(DIGESTS[oid]())
    h.update(data)
    return h.finalize()


def _attribute(attr_type, value):
    attribute = rfc5652.Attribute()
    attribute["attrType"] = attr_type
    attribute["attrValues"][0] = univ.Any(encoder.encode(value))
    return attribute


def sign_signed_data(data: bytes, signer: Certificate, key_name: str, key,
                     digest_oid: str = SHAKE256, econtent_type=None) -> bytes:
    """Sign `data` as attached content. With `econtent_type`, `data` is the bare value of
    that type (the v2 layout signs an AuthEnvelopedData value directly)."""
    dsa_name = _cert_algorithm(signer, ML_DSA)
    _need(digest_oid in ALLOWED_DIGESTS[dsa_name], "Digest too weak for this ML-DSA level")
    content_oid = rfc5652.id_data if econtent_type is None else univ.ObjectIdentifier(econtent_type)
    _need(dsa_name == key_name and key.public_key().public_bytes_raw() == signer.public_key().public_bytes_raw(),
          "Signing key does not match the signer certificate")
    now = datetime.datetime.now(datetime.timezone.utc)
    si = rfc5652.SignerInfo()
    si["version"] = 1
    signer.issuer_and_serial(si["sid"]["issuerAndSerialNumber"])
    si["digestAlgorithm"] = _algorithm(digest_oid)
    attrs = si["signedAttrs"]
    for i, attribute in enumerate((
            _attribute(ID_CONTENT_TYPE, content_oid),
            _attribute(ID_SIGNING_TIME, useful.UTCTime(now.strftime("%y%m%d%H%M%SZ"))),
            _attribute(ID_MESSAGE_DIGEST, univ.OctetString(_digest(digest_oid, data))))):
        attrs[i] = attribute
    si["signatureAlgorithm"] = _algorithm(signer.algorithm)
    si["signature"] = key.sign(_signed_attrs_input(si["signedAttrs"]))

    signed = rfc5652.SignedData()
    # RFC 5652 section 5.1: version 3 when the encapsulated content is not id-data.
    signed["version"] = 1 if content_oid == rfc5652.id_data else 3
    signed["digestAlgorithms"][0] = _algorithm(digest_oid)
    signed["encapContentInfo"]["eContentType"] = content_oid
    signed["encapContentInfo"]["eContent"] = signed["encapContentInfo"]["eContent"].clone(data)
    signed["signerInfos"][0] = si
    return _content_info(rfc5652.id_signedData, signed)


def _single_attribute(attrs, oid):
    found = [a for a in attrs if a["attrType"] == oid]
    _need(len(found) == 1 and len(found[0]["attrValues"]) == 1, "Signed attribute missing or repeated")
    return bytes(found[0]["attrValues"][0])


def _check_versions(signed, si):
    """RFC 5652 sections 5.1 and 5.3. The version fields sit outside the signature, so without this
    they could be changed in transit and the envelope would still open (found by exhaustive bit-flip
    scan; the OpenSSL path accepts the same changes)."""
    _need(not signed["crls"].hasValue(), "CRLs are not used by this profile")
    if signed["certificates"].hasValue():
        _need(all(c.getName() == "certificate" for c in signed["certificates"]),
              "Only plain X.509 certificates may be embedded")
    sid_kind = si["sid"].getName()
    _need(int(si["version"]) == {"issuerAndSerialNumber": 1, "subjectKeyIdentifier": 3}[sid_kind],
          "SignerInfo version does not match its signer identifier")
    expected = 3 if (sid_kind == "subjectKeyIdentifier" or
                     signed["encapContentInfo"]["eContentType"] != rfc5652.id_data) else 1
    _need(int(signed["version"]) == expected, "SignedData version does not match its contents")


def verify_signed_data(wire: bytes, signer: Certificate) -> bytes:
    dsa_name = _cert_algorithm(signer, ML_DSA)
    info = _decode(wire, rfc5652.ContentInfo())
    _need(info["contentType"] == rfc5652.id_signedData, "Not SignedData")
    signed = _decode(info["content"], rfc5652.SignedData())
    _need(len(signed["signerInfos"]) == 1, "Exactly one signer is required")
    si = signed["signerInfos"][0]
    _check_versions(signed, si)
    # Embedded certificates confer no authority. Only the supplied signer certificate is eligible.
    _need(signer.matches(si["sid"]), "Signer is not the supplied certificate")
    _need(_no_parameters(si["signatureAlgorithm"]) == signer.algorithm, "Signature algorithm mismatch")
    content = signed["encapContentInfo"]
    _need(content["eContent"].hasValue(), "Detached content is not supported")
    data = bytes(content["eContent"])
    if si["signedAttrs"].hasValue():
        digest_oid = _no_parameters(si["digestAlgorithm"])
        _need(digest_oid in ALLOWED_DIGESTS[dsa_name], "Digest too weak for this ML-DSA level")
        _need(any(str(d["algorithm"]) == digest_oid for d in signed["digestAlgorithms"]),
              "Signer digest not listed in digestAlgorithms")
        attrs = si["signedAttrs"]
        types = [str(a["attrType"]) for a in attrs]
        _need(len(types) == len(set(types)), "Repeated signed attribute")
        claimed_type = _decode(_single_attribute(attrs, ID_CONTENT_TYPE), univ.ObjectIdentifier())
        _need(claimed_type == content["eContentType"], "content-type attribute mismatch")
        claimed = bytes(_decode(_single_attribute(attrs, ID_MESSAGE_DIGEST), univ.OctetString()))
        _need(claimed == _digest(digest_oid, data), "message-digest attribute mismatch")
        message = _signed_attrs_input(attrs)
    else:
        _need(content["eContentType"] == rfc5652.id_data, "Unsigned-attribute form needs id-data")
        message = data
    signer.public_key().verify(bytes(si["signature"]), message)
    return data


# ---------------------------------------------------------------- backend

class NativeBackend:
    """Same four calls as OpenSSLBackend. PREVIEW until the Lane 20 acceptance matrix is green."""
    name = "native"

    def _guard(self, operation, *args):
        try:
            return operation(*args)
        except NativeRefusal:
            raise
        except _INPUT_ERRORS as exc:
            raise NativeRefusal(f"Native backend refused the input ({type(exc).__name__})") from exc

    def encrypt_cms(self, data, recipient_cert, entry=None):
        entry = entry or PROFILES["v1"]

        def run():
            cert = Certificate.from_file(recipient_cert)
            _need(cert.algorithm == entry.kem_oid, "Recipient certificate does not match the suite")
            _need((entry.wrap_oid, entry.content_oid) == (SEAL_WRAP, SEAL_GCM), "Unsupported suite")
            return seal_auth_enveloped(bytes(data), cert, entry.kdf_oid)
        return self._guard(run)

    def sign_cms(self, data, signer_cert, signer_key, entry=None, econtent_type=None):
        entry = entry or PROFILES["v1"]

        def run():
            name, key = load_private_key(signer_key, ML_DSA)
            cert = Certificate.from_file(signer_cert)
            _need(cert.algorithm == entry.signature_oid, "Signer certificate does not match the suite")
            # OpenSSL signs ML-DSA attributes with SHAKE256 unless the suite names a digest.
            return sign_signed_data(bytes(data), cert, name, key,
                                    entry.digest_oid or SHAKE256, econtent_type)
        return self._guard(run)

    def public_key_der(self, path, kind):
        """SubjectPublicKeyInfo DER of a certificate ("cert") or of a private key ("key")."""
        def run():
            if kind == "cert":
                public = Certificate.from_file(path).public_key()
            elif isinstance(path, _OperationKey):
                public = path.key.public_key()
            else:
                data = Path(path).read_bytes()
                family = ML_DSA if _private_key_oid(data) in ML_DSA else ML_KEM
                public = load_private_key(path, family)[1].public_key()
            return public.public_bytes(serialization.Encoding.DER,
                                       serialization.PublicFormat.SubjectPublicKeyInfo)
        return self._guard(run)

    def verify_cms(self, wire, signer_cert):
        return self._guard(lambda: verify_signed_data(bytes(wire), Certificate.from_file(signer_cert)))

    def decrypt_cms(self, wire, recipient_cert, recipient_key):
        def run():
            cert = Certificate.from_file(recipient_cert)
            name, key = load_private_key(recipient_key, ML_KEM)
            _need(_cert_algorithm(cert, ML_KEM) == name and
                  key.public_key().public_bytes_raw() == cert.public_key().public_bytes_raw(),
                  "Recipient key does not match the recipient certificate")

            def decapsulate(kem_name, kemct):
                _need(kem_name == name, "Envelope KEM does not match the recipient key")
                return key.decapsulate(kemct)
            return open_auth_enveloped(bytes(wire), cert.matches, decapsulate)
        return self._guard(run)
