"""Approved native CMS provider and the Protocol-Q delivery suite."""
import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Suite:
    name: str
    recipient: str
    signature: str
    recipient_options: tuple[str, ...]
    signing_options: tuple[str, ...]
    recipient_oid: str
    signature_oid: str
    # Further identifiers the comparison harness must find in the printed structures.
    required_oids: tuple[str, ...] = ()


# Identifiers, each checked against the cited section before use.
ML_KEM_768 = "2.16.840.1.101.3.4.4.2"       # RFC 9936 §3, id-alg-ml-kem-768
ML_KEM_1024 = "2.16.840.1.101.3.4.4.3"      # RFC 9936 §3, id-alg-ml-kem-1024
ML_DSA_65 = "2.16.840.1.101.3.4.3.18"       # RFC 9882 §2, id-ml-dsa-65
ML_DSA_87 = "2.16.840.1.101.3.4.3.19"       # RFC 9882 §2, id-ml-dsa-87
SLH_DSA_SHA2_192S = "2.16.840.1.101.3.4.3.22"  # RFC 9814 §3, id-slh-dsa-sha2-192s
HKDF_SHA256 = "1.2.840.113549.1.9.16.3.28"  # RFC 8619 §2, id-alg-hkdf-with-sha256
HKDF_SHA384 = "1.2.840.113549.1.9.16.3.29"  # RFC 8619 §2, id-alg-hkdf-with-sha384
AES256_WRAP = "2.16.840.1.101.3.4.1.45"     # RFC 3565 §2.3.2, id-aes256-wrap
AES256_GCM = "2.16.840.1.101.3.4.1.46"      # RFC 5084 §3.2, id-aes256-GCM
SHA512 = "2.16.840.1.101.3.4.2.3"           # RFC 5754 §2.4, id-sha512
ORI_KEM = "1.2.840.113549.1.9.16.13.3"      # RFC 9629 §3, id-ori-kem

ALGORITHM_NAMES = {ML_KEM_768: "ML-KEM-768", ML_KEM_1024: "ML-KEM-1024",
                   ML_DSA_65: "ML-DSA-65", ML_DSA_87: "ML-DSA-87",
                   SLH_DSA_SHA2_192S: "SLH-DSA-SHA2-192s"}


@dataclass(frozen=True)
class Profile:
    """One named algorithm suite. Every field is matched exactly on seal and open."""
    name: str
    rank: int
    kem_oid: str
    signature_oid: str
    kdf_oid: str
    wrap_oid: str
    content_oid: str
    # None keeps v1 behaviour: v1 never constrained the signed-attribute digest.
    digest_oid: str | None
    recipient_options: tuple[str, ...]
    signing_options: tuple[str, ...]
    # Engines able to build and check this suite's signature.
    engines: tuple[str, ...] = ("openssl", "native")

    @property
    def kem(self):
        return ALGORITHM_NAMES[self.kem_oid]

    @property
    def signature(self):
        return ALGORITHM_NAMES[self.signature_oid]


PROFILES = {
    "v1": Profile("v1", 1, ML_KEM_768, ML_DSA_65, HKDF_SHA256, AES256_WRAP, AES256_GCM, None,
                  ("-recip_kdf", "HKDF-SHA256"), ()),
    # CNSA 2.0 parameter sets: NSA U/OO/194427-22, PP-24-4014, Dec 2024 Ver. 2.1, p. 3
    # (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512). RFC 9882 §3.3 Table 1 allows
    # SHA-512, SHA3-512 or SHAKE256 for ML-DSA-87; only SHA-512 is in both lists.
    # RFC 9936 §2.1 makes HKDF-SHA-256 the MUST and lets other KDFs be used.
    "cnsa2": Profile("cnsa2", 2, ML_KEM_1024, ML_DSA_87, HKDF_SHA384, AES256_WRAP, AES256_GCM, SHA512,
                     ("-recip_kdf", "HKDF-SHA384"), ("-md", "sha512")),
    # Hash-based signature beside the v1 recipient half. The signature rests on SHA-2 alone, so
    # authorship survives a break of the lattice signatures; confidentiality is still ML-KEM.
    # RFC 9814 §4 pairs the 192-bit SHA-2 sets with SHA-512 for signed attributes. OpenSSL will
    # also sign them with SHA-256 if asked, so the digest is pinned here and checked on open.
    # Ranked level with v1: both are category 3 parameter sets.
    "slh192": Profile("slh192", 1, ML_KEM_768, SLH_DSA_SHA2_192S, HKDF_SHA256, AES256_WRAP,
                      AES256_GCM, SHA512, ("-recip_kdf", "HKDF-SHA256"), ("-md", "sha512"),
                      ("openssl",)),
}


def profile(name):
    try:
        return PROFILES[name]
    except KeyError:
        raise ValueError(f"Unknown suite {name!r}; expected one of {', '.join(PROFILES)}") from None


def suite_for(entry):
    """Comparison-harness view of a profile."""
    required = (entry.kdf_oid, entry.wrap_oid) + ((entry.digest_oid,) if entry.digest_oid else ())
    label = "protocol-q" if entry.name == "v1" else "protocol-q-" + entry.name
    return Suite(label, entry.kem, entry.signature, entry.recipient_options, entry.signing_options,
                 entry.kem_oid, entry.signature_oid, required)


PRIMARY = suite_for(PROFILES["v1"])
CNSA2 = suite_for(PROFILES["cnsa2"])


class Provider:
    def __init__(self, executable: Path, expected_sha256: str):
        self.path = executable.resolve(strict=True)
        self.sha256 = hashlib.sha256(self.path.read_bytes()).hexdigest()
        if self.sha256 != expected_sha256:
            raise ValueError("OpenSSL executable digest mismatch")
        self.env = {"OPENSSL_CONF": os.devnull}
        if os.name == "nt":
            self.env["SystemRoot"] = os.environ["SystemRoot"]
        version = self.run(["version"]).decode().strip()
        versions = re.findall(r"OpenSSL (\d+)\.(\d+)\.(\d+)(?= )", version)
        if not versions or len(set(versions)) != 1:
            raise ValueError("Unrecognized or mismatched OpenSSL CLI and library")
        major, minor, patch = map(int, versions[0])
        if major != 4 or minor not in (0, 1) or patch < {0: 4, 1: 1}[minor]:
            raise ValueError("Provider outside the Protocol L qualification range")
        self.version = version

    def invoke(self, args, data=b""):
        return subprocess.run([str(self.path), *args], input=data, capture_output=True,
                              cwd=self.path.parent, env=self.env, timeout=30, check=False)

    def run(self, args, data=b""):
        proc = self.invoke(args, data)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode(errors="replace").strip()[:1200])
        return proc.stdout
