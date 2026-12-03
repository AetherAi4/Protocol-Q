"""Compare CMS envelopes on generated fixture identities and identical public bytes."""
from __future__ import annotations

import hashlib
import os
import re
import statistics
import subprocess
import tempfile
import time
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


PRIMARY = Suite("protocol-q", "ML-KEM-768", "ML-DSA-65",
                ("-recip_kdf", "HKDF-SHA256"), (),
                "2.16.840.1.101.3.4.4.2", "2.16.840.1.101.3.4.3.18")
BASELINES = (
    Suite("rsa-3072", "RSA", "RSA",
          ("-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256",
           "-keyopt", "rsa_mgf1_md:sha256"),
          ("-md", "sha256", "-keyopt", "rsa_padding_mode:pss"),
          "1.2.840.113549.1.1.7", "1.2.840.113549.1.1.10"),
    Suite("p256", "EC", "EC", ("-keyopt", "ecdh_kdf_md:sha256"), ("-md", "sha256"),
          "1.3.132.1.11.1", "1.2.840.10045.4.3.2"),
)
PAYLOAD = b"Protocol-Q public qualification fixture v1\n"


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


def _key(provider, algorithm, destination):
    options = {"RSA": ["-pkeyopt", "rsa_keygen_bits:3072"],
               "EC": ["-pkeyopt", "ec_paramgen_curve:P-256"]}.get(algorithm, [])
    provider.run(["genpkey", "-algorithm", algorithm, *options, "-out", destination])


def _identities(provider, suite, directory):
    signer, cert = directory / "sender.key", directory / "sender.pem"
    recipient, recipient_cert = directory / "recipient.key", directory / "recipient.pem"
    public = directory / "recipient.pub"
    config = directory / "fixture.cnf"
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
    _key(provider, suite.signature, signer)
    provider.run(["req", "-new", "-x509", "-config", config, "-key", signer, "-days", "1",
                  "-subj", "/CN=Protocol-Q fixture sender", "-set_serial", "1", "-out", cert])
    _key(provider, suite.recipient, recipient)
    provider.run(["pkey", "-in", recipient, "-pubout", "-out", public])
    provider.run(["x509", "-new", "-force_pubkey", public, "-CA", cert, "-CAkey", signer,
                  "-set_serial", "2", "-subj", "/CN=Protocol-Q fixture recipient",
                  "-days", "1", "-out", recipient_cert])
    return signer, cert, recipient, recipient_cert


def _compare(provider, suite, directory, repeats):
    signer, cert, recipient, recipient_cert = _identities(provider, suite, directory)
    # Pin the exact signer certificate. The synthetic self-signed identity has no PKI.
    verify = ["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
              "-certfile", cert, "-noverify"]
    sign = ["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap",
            "-outform", "DER", "-signer", cert, "-inkey", signer, *suite.signing_options]
    dec = ["cms", "-decrypt", "-binary", "-inform", "DER", "-recip", recipient_cert,
           "-inkey", recipient]
    enc = ["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm"]
    if suite.recipient != "RSA":
        enc.append("-aes256-wrap")
    enc.extend(["-recip", recipient_cert, *suite.recipient_options])
    elapsed = []
    digests = set()
    for _ in range(repeats):
        start = time.perf_counter()
        encrypted = provider.run(enc, PAYLOAD)
        signed = provider.run(sign, encrypted)
        verified = provider.run(verify, signed)
        if verified != encrypted or provider.run(dec, verified) != PAYLOAD:
            raise ValueError("Exact content verification failed")
        elapsed.append((time.perf_counter() - start) * 1000)
        digests.add(hashlib.sha256(encrypted).hexdigest())

    # Inspect the provider-generated fixture, including the negotiated algorithm OIDs.
    # This is a conformance measurement, not a parser for untrusted incoming wire data.
    def describe(wire):
        return provider.run(["cms", "-cmsout", "-print", "-inform", "DER"], wire).decode()
    outer, inner = describe(signed), describe(encrypted)
    required = [suite.recipient_oid, "2.16.840.1.101.3.4.1.46"]
    if suite == PRIMARY:
        required.extend(["1.2.840.113549.1.9.16.3.28", "2.16.840.1.101.3.4.1.45"])
    if suite.signature_oid not in outer or any(oid not in inner for oid in required):
        raise ValueError("Fixture used an unexpected algorithm")

    def damaged(data):
        return data[:-1] + bytes([data[-1] ^ 1])
    # Re-sign the changed AuthEnvelopedData so that tag rejection is tested independently.
    bad_inner = provider.run(verify, provider.run(sign, damaged(encrypted)))
    wrong_key = directory / "other.key"
    _key(provider, suite.recipient, wrong_key)
    wrong_signer = [recipient_cert if arg == cert else arg for arg in verify]
    refusals = {
        "changed_sender_signature": provider.invoke(verify, damaged(signed)).returncode != 0,
        "wrong_trusted_sender": provider.invoke(wrong_signer, signed).returncode != 0,
        "changed_gcm_tag_with_valid_signature": provider.invoke(dec, bad_inner).returncode != 0,
        "wrong_recipient_key": provider.invoke([*dec[:-1], wrong_key], encrypted).returncode != 0,
    }
    if not all(refusals.values()) or len(digests) != repeats:
        raise ValueError("Fixture control or fresh-encryption check failed")
    return {"profile": suite.name, "recipient_algorithm": suite.recipient,
            "sender_algorithm": suite.signature, "payload_bytes": len(PAYLOAD),
            "encrypted_der_bytes": len(encrypted), "signed_der_bytes": len(signed),
            "round_trips": repeats, "distinct_encryptions": len(digests),
            "median_round_trip_ms": round(statistics.median(elapsed), 2),
            "exact_recovery": True, "refused": refusals}


def compare(provider, suites=(PRIMARY,), repeats=3):
    if not 1 <= repeats <= 100:
        raise ValueError("repeats must be between 1 and 100")
    rows = []
    for suite in suites:
        with tempfile.TemporaryDirectory(prefix="protocol-q-fixture-") as folder:
            rows.append(_compare(provider, suite, Path(folder), repeats))
    return {"openssl_version": provider.version, "openssl_sha256": provider.sha256,
            "payload_sha256": hashlib.sha256(PAYLOAD).hexdigest(), "measurements": rows}
