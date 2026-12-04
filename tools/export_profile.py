"""Export the public profile candidate from four committed Git blobs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = "fixtures/protocol-q-v1"
ENVELOPE = f"{FIXTURE}/envelope.der"
MANIFEST = f"{FIXTURE}/manifest.json"
MEMBERS = (
    "PROFILE.md",
    ENVELOPE,
    f"{FIXTURE}/sender.pem",
    MANIFEST,
)


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def export(revision, output):
    commit = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    payloads = {name: git("cat-file", "blob", f"{commit}:{name}") for name in MEMBERS}
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()}
    if hashes[ENVELOPE] != json.loads(payloads[MANIFEST])["signed_sha256"]:
        raise ValueError("Envelope digest disagrees with the fixture manifest")
    archive = io.BytesIO()
    with ZipFile(archive, "w") as bundle:
        for name, data in payloads.items():
            member = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            bundle.writestr(member, data)
    raw = archive.getvalue()
    with output.open("xb") as stream:
        stream.write(raw)
    return {"source_commit": commit, "members_sha256": hashes,
            "zip_sha256": hashlib.sha256(raw).hexdigest(), "license_status": "proposed-apache-2.0"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(export(args.revision, args.output), indent=2))
