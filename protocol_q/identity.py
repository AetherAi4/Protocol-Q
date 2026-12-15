"""Identities for the simple commands: keygen, fingerprint, enroll, and --to / --from resolution.

An identity is two files.
  NAME.pem  public. Two certificates: the ML-DSA-65 signing certificate (self-signed), then the
            ML-KEM-768 encryption certificate, which that signing key issued.
  NAME.key  private. The two matching PKCS#8 keys, seed-only, in the same order. Unencrypted;
            keeping it safe is the owner's job.
The fingerprint people read aloud is the DER SHA-256 of the signing certificate. The encryption
certificate is accepted only if that signing key verifiably issued it.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import os
import re
import ssl
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
PEM_KEY = re.compile(rb"-----BEGIN PRIVATE KEY-----[A-Za-z0-9+/=\s]+?-----END PRIVATE KEY-----")
ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
ML_KEM_768 = "2.16.840.1.101.3.4.4.2"
ML_DSA_87 = "2.16.840.1.101.3.4.3.19"
ML_KEM_1024 = "2.16.840.1.101.3.4.4.3"
SLH_DSA_SHA2_192S = "2.16.840.1.101.3.4.3.22"
# Suite name -> (signing key type, decryption key type). Same names as provider.PROFILES.
PROFILES = {"v1": (ML_DSA_65, ML_KEM_768), "cnsa2": (ML_DSA_87, ML_KEM_1024),
            "slh192": (SLH_DSA_SHA2_192S, ML_KEM_768)}
_OPENSSL_NAMES = {"v1": ("ML-DSA-65", "ML-KEM-768"), "cnsa2": ("ML-DSA-87", "ML-KEM-1024"),
                  "slh192": ("SLH-DSA-SHA2-192s", "ML-KEM-768")}
# Signing key types the bundled Python library cannot check. Their issuance check runs in the
# approved OpenSSL instead, which the command line hands over with use_provider().
_OPENSSL_ONLY = (SLH_DSA_SHA2_192S,)
_provider = None


def use_provider(provider):
    """Give identity checks an approved OpenSSL for key types the Python library lacks."""
    global _provider
    _provider = provider
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
VALID_DAYS = 365


class IdentityError(ValueError):
    """An identity, fingerprint or peer entry was refused."""


def home() -> Path:
    return Path(os.environ.get("PROTOCOL_Q_HOME") or Path.home() / ".protocol-q")


def peers_dir() -> Path:
    return home() / "peers"


def _check_name(name):
    if not NAME.fullmatch(name):
        raise IdentityError("Names use letters, digits, '.', '_' or '-' (up to 64 characters)")
    return name


def normalize_fingerprint(text: str) -> str:
    """The 64 lowercase hex digits for a fingerprint given as hex, 25 words or a QR payload.
    Every form decodes to the full 32-byte digest; nothing shorter is ever compared."""
    from .fpwords import DIGEST_BYTES, FingerprintFormError, parse
    try:
        digest = parse(text)
    except FingerprintFormError as exc:
        raise IdentityError(str(exc)) from exc
    if len(digest) != DIGEST_BYTES:
        raise IdentityError("A fingerprint must decode to exactly 32 bytes")
    return digest.hex()


def format_fingerprint(hexdigest: str) -> str:
    return " ".join(hexdigest[i:i + 4].upper() for i in range(0, 64, 4))


# ---------------------------------------------------------------- reading public bundles

def _der_blocks(data: bytes):
    return [ssl.PEM_cert_to_DER_cert(b.decode("ascii")) for b in PEM_CERT.findall(data)]


def _spki_oid(der: bytes) -> str:
    from pyasn1.codec.der import decoder
    from pyasn1_alt_modules import rfc5280
    cert, rest = decoder.decode(der, asn1Spec=rfc5280.Certificate())
    if rest:
        raise IdentityError("Trailing data after a certificate")
    return str(cert["tbsCertificate"]["subjectPublicKeyInfo"]["algorithm"]["algorithm"])


def read_bundle(path: Path, *, max_bytes=262144):
    """Return (signing_der, encryption_der) after checking order, key types and issuance."""
    with Path(path).open("rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise IdentityError("Identity file is too large")
    return _parse_bundle(data)


def _parse_bundle(data: bytes):
    blocks = _der_blocks(data)
    stripped = PEM_CERT.sub(b"", data).strip()
    if len(blocks) != 2 or stripped:
        raise IdentityError("An identity file holds exactly two PEM certificates and nothing else")
    signing, encryption = blocks
    if (_spki_oid(signing), _spki_oid(encryption)) not in PROFILES.values():
        raise IdentityError("Identity is not a supported profile (signing certificate first)")
    _check_issued(signing, encryption)
    return signing, encryption


def _check_issued_openssl(signing_der, encryption_der):
    """The same two signature checks the Python path makes, run in the approved OpenSSL:
    the signing certificate signed itself, and it signed the encryption certificate."""
    from pyasn1.codec.der import decoder, encoder
    from pyasn1_alt_modules import rfc5280
    if _provider is None:
        raise IdentityError("This identity uses a hash-based signing key; checking it needs "
                            "--openssl and --sha256")
    refused = IdentityError("The encryption certificate was not issued by the signing key")
    signer = decoder.decode(signing_der, asn1Spec=rfc5280.Certificate())[0]
    key_type = signer["tbsCertificate"]["subjectPublicKeyInfo"]["algorithm"]
    with tempfile.TemporaryDirectory(prefix="protocol-q-issued-") as folder:
        os.chmod(folder, 0o700)
        folder = Path(folder)
        (folder / "s.pem").write_bytes(_pem(signing_der))
        pub = folder / "s.pub"
        pub.write_bytes(_provider.run(["x509", "-in", folder / "s.pem", "-noout", "-pubkey"]))
        for index, der in enumerate((signing_der, encryption_der)):
            cert = decoder.decode(der, asn1Spec=rfc5280.Certificate())[0]
            tbs = cert["tbsCertificate"]
            named = cert["signatureAlgorithm"]
            if (encoder.encode(tbs["issuer"]) != encoder.encode(signer["tbsCertificate"]["subject"])
                    or named["algorithm"] != key_type["algorithm"] or named["parameters"].hasValue()
                    or encoder.encode(tbs["signature"]) != encoder.encode(named)):
                raise refused
            body, sig = folder / f"{index}.tbs", folder / f"{index}.sig"
            body.write_bytes(encoder.encode(tbs))
            sig.write_bytes(cert["signature"].asOctets())
            proc = _provider.invoke(["pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin",
                                     "-in", body, "-sigfile", sig])
            if proc.returncode:
                raise refused


def _check_issued(signing_der, encryption_der):
    if _spki_oid(signing_der) in _OPENSSL_ONLY:
        return _check_issued_openssl(signing_der, encryption_der)
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    signer = x509.load_der_x509_certificate(signing_der)
    child = x509.load_der_x509_certificate(encryption_der)
    try:
        signer.verify_directly_issued_by(signer)
        child.verify_directly_issued_by(signer)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise IdentityError("The encryption certificate was not issued by the signing key") from exc


def fingerprint(path: Path) -> str:
    signing, _ = read_bundle(path)
    return hashlib.sha256(signing).hexdigest()


# ---------------------------------------------------------------- private key files

def _key_oid(pem_block: bytes) -> str:
    from pyasn1.codec.der import decoder
    from pyasn1_alt_modules import rfc5958
    body = b"".join(pem_block.split(b"\n")[1:-1])
    info, rest = decoder.decode(base64.b64decode(body), asn1Spec=rfc5958.OneAsymmetricKey())
    if rest:
        raise IdentityError("Trailing data after a private key")
    return str(info["privateKeyAlgorithm"]["algorithm"])


def _key_blocks(path: Path):
    blocks = [b.replace(b"\r\n", b"\n") for b in PEM_KEY.findall(Path(path).read_bytes())]
    if not blocks:
        raise IdentityError("No unencrypted PEM private key found")
    return blocks


def _windows_system_directory() -> Path:
    # Resolve trusted system utilities even when the caller supplies a minimal environment.
    import ctypes
    directory = ctypes.create_unicode_buffer(32768)
    get_directory = ctypes.WinDLL("kernel32.dll", use_last_error=True).GetSystemDirectoryW
    get_directory.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    get_directory.restype = ctypes.c_uint
    length = get_directory(directory, len(directory))
    if not 0 < length < len(directory):
        raise IdentityError("Cannot resolve the Windows system directory")
    return Path(directory.value)


def _windows_private_acl(path: Path):
    # An inherited USERNAME can name a different account, or be missing under isolation.
    system = _windows_system_directory()
    result = subprocess.run([str(system / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
                            check=True, capture_output=True, timeout=10)
    match = re.search(rb',"(S-1-[0-9]+(?:-[0-9]+)+)"\s*\Z', result.stdout)
    if not match:
        raise IdentityError("Cannot determine the Windows account SID")
    sid = match.group(1).decode("ascii")
    subprocess.run([str(system / "icacls.exe"), str(path), "/inheritance:r", "/grant:r",
                    f"*{sid}:F"], check=True, capture_output=True, timeout=30)


def write_private(path: Path, data: bytes):
    """Create a new private file: 0600 on POSIX, owner-only ACL on Windows. Never overwrites."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name == "nt":
                _windows_private_acl(path)
            stream.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _write_public(path: Path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


@contextmanager
def operation_files(cert_path: Path, key_path: Path, role: str):
    """Yield (single_cert_path, single_key_path) for one role ('sign' or 'decrypt') in a private
    temporary folder. Accepts either an identity bundle or the RC4 one-cert / one-key files."""
    want_key = {"sign": (ML_DSA_65, ML_DSA_87, SLH_DSA_SHA2_192S),
                "decrypt": (ML_KEM_768, ML_KEM_1024)}[role]
    with tempfile.TemporaryDirectory(prefix="protocol-q-") as folder:
        os.chmod(folder, 0o700)
        folder = Path(folder)
        cert_out, key_out = folder / "cert.pem", folder / "key.pem"
        data = Path(cert_path).read_bytes()
        if len(PEM_CERT.findall(data)) == 2:
            signing, encryption = read_bundle(cert_path)
            cert_out.write_bytes(_pem(signing if role == "sign" else encryption))
        else:
            cert_out.write_bytes(data)
        blocks = _key_blocks(key_path)
        chosen = [b for b in blocks if _key_oid(b) in want_key] if len(blocks) > 1 else blocks
        if len(chosen) != 1:
            raise IdentityError("The key file does not hold exactly one key for this operation")
        write_private(key_out, chosen[0])
        yield cert_out, key_out


def _pem(der: bytes) -> bytes:
    return ssl.DER_cert_to_PEM_cert(der).encode("ascii")


def single_cert(bundle: Path, role: str, folder: Path) -> tuple[Path, str]:
    """Write one certificate from a verified bundle; return its path and DER SHA-256 pin."""
    signing, encryption = read_bundle(bundle)
    der = signing if role == "sign" else encryption
    out = folder / f"{role}.pem"
    out.write_bytes(_pem(der))
    return out, hashlib.sha256(der).hexdigest()


# ---------------------------------------------------------------- keygen

def keygen(name: str, directory: Path, profile: str = "v1", backend: str = "native", provider=None):
    _check_name(name)
    if profile not in PROFILES:
        raise IdentityError(f"Unknown suite {profile!r}")
    key_path, pem_path = directory / f"{name}.key", directory / f"{name}.pem"
    for path in (key_path, pem_path):
        if path.exists():
            raise FileExistsError(f"{path.name} already exists")
    if backend == "native" and PROFILES[profile][0] in _OPENSSL_ONLY:
        raise IdentityError(f"Suite {profile} keys need --backend openssl: the native engine "
                            "has no SLH-DSA yet")
    if backend == "native":
        key_pem, cert_pem = _keygen_native(name, profile)
    elif backend == "openssl":
        key_pem, cert_pem = _keygen_openssl(name, provider, profile)
        use_provider(provider)
    else:
        raise IdentityError("Unknown backend")
    write_private(key_path, key_pem)
    try:
        _write_public(pem_path, cert_pem)
    except BaseException:
        key_path.unlink()
        raise
    return key_path, pem_path, fingerprint(pem_path)


def _keygen_native(name, suite="v1"):
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    signing_cls, decrypting_cls = {"v1": (mldsa.MLDSA65PrivateKey, mlkem.MLKEM768PrivateKey),
                                   "cnsa2": (mldsa.MLDSA87PrivateKey, mlkem.MLKEM1024PrivateKey)}[suite]
    return _native_bundle(name, signing_cls.generate(), decrypting_cls.generate())


def _native_bundle(name, signing, decrypting):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

    def cert(public, serial):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(public).serial_number(serial).not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=VALID_DAYS)).sign(signing, None))
    pem = serialization.Encoding.PEM
    certs = (cert(signing.public_key(), 1).public_bytes(pem)
             + cert(decrypting.public_key(), 2).public_bytes(pem))
    keys = b"".join(k.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                    for k in (signing, decrypting))
    return keys, certs


def _keygen_openssl(name, provider, suite="v1"):
    if provider is None:
        raise IdentityError("The openssl backend needs --openssl and --sha256")
    with tempfile.TemporaryDirectory(prefix="protocol-q-keygen-") as folder:
        os.chmod(folder, 0o700)
        d = Path(folder)
        sk, kk, pub, sc, kc, cnf = (d / n for n in ("s.key", "k.key", "k.pub", "s.pem", "k.pem", "c.cnf"))
        cnf.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
        dsa, kem = _OPENSSL_NAMES[suite]
        seed_only = (["-provparam", "ml-dsa.output_formats=seed-only"]
                     if dsa.startswith("ML-DSA") else [])
        provider.run(["genpkey", "-algorithm", dsa, *seed_only, "-out", sk])
        provider.run(["genpkey", "-algorithm", kem, "-provparam", "ml-kem.output_formats=seed-only",
                      "-out", kk])
        provider.run(["req", "-new", "-x509", "-config", cnf, "-key", sk, "-days", str(VALID_DAYS),
                      "-subj", f"/CN={name}", "-set_serial", "1", "-out", sc])
        provider.run(["pkey", "-in", kk, "-pubout", "-out", pub])
        provider.run(["x509", "-new", "-force_pubkey", pub, "-CA", sc, "-CAkey", sk, "-set_serial", "2",
                      "-subj", f"/CN={name}", "-days", str(VALID_DAYS), "-out", kc])
        return sk.read_bytes() + kk.read_bytes(), sc.read_bytes() + kc.read_bytes()


# ---------------------------------------------------------------- peers

def enroll(bundle: Path, expected: str, name: str | None = None) -> tuple[str, Path]:
    """Store a peer only if its fingerprint matches what the person read aloud. No other path in."""
    try:
        expected = normalize_fingerprint(expected)
    except IdentityError as exc:
        raise IdentityError(f"{exc} Nothing was enrolled.") from exc
    actual = fingerprint(bundle)
    if not hmac.compare_digest(actual, expected):
        raise IdentityError("Fingerprint mismatch: nothing was enrolled. Re-check it with the other person.")
    data = Path(bundle).read_bytes()
    if PEM_KEY.search(data):
        raise IdentityError("That file contains a private key; enroll only the other person's .pem")
    name = _check_name(name or Path(bundle).stem)
    folder = peers_dir()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = folder / f"{name}.pem"
    if target.exists():
        raise FileExistsError(f"A peer named {name} is already enrolled")
    _write_public(target, data)
    _write_public(folder / f"{name}.fingerprint", (actual + "\n").encode("ascii"))
    return name, target


def resolve_peer(name: str) -> Path:
    """An enrolled peer, re-checked against the fingerprint confirmed at enrollment."""
    folder = peers_dir()
    path, record = folder / f"{_check_name(name)}.pem", folder / f"{name}.fingerprint"
    if not path.is_file() or not record.is_file():
        raise IdentityError(f"No enrolled peer named {name}. Run: protocol-q enroll {name}.pem --expect ...")
    if not hmac.compare_digest(fingerprint(path), record.read_text(encoding="ascii").strip()):
        raise IdentityError(f"Enrolled peer {name} no longer matches its confirmed fingerprint")
    return path


def peer_for_transfer(peer: str, expected: str | None) -> Path:
    """--to/--from accepts an enrolled name, or a .pem file plus --expect (enroll on first use).
    A .pem file is never used without a fingerprint the person confirmed."""
    candidate = Path(peer)
    if candidate.suffix.lower() == ".pem":
        if not expected:
            raise IdentityError(f"Confirm {candidate.name} first: add --expect with the fingerprint "
                                "the other person read to you")
        name = _check_name(candidate.stem)
        if (peers_dir() / f"{name}.pem").exists():
            path = resolve_peer(name)
            if not hmac.compare_digest(fingerprint(path), normalize_fingerprint(expected)):
                raise IdentityError(f"A different {name} is already enrolled; nothing was changed")
            if fingerprint(candidate) != fingerprint(path):
                raise IdentityError(f"{candidate.name} differs from the enrolled {name}")
            return path
        return enroll(candidate, expected, name)[1]
    path = resolve_peer(peer)
    if expected and not hmac.compare_digest(fingerprint(path), normalize_fingerprint(expected)):
        raise IdentityError(f"Enrolled peer {peer} does not match --expect")
    return path
