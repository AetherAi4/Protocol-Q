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


PRIMARY = Suite("protocol-q", "ML-KEM-768", "ML-DSA-65",
                ("-recip_kdf", "HKDF-SHA256"), (),
                "2.16.840.1.101.3.4.4.2", "2.16.840.1.101.3.4.3.18")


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
