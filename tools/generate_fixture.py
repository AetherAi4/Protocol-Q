"""Generate a public fixture vector for one named suite. Private keys never leave a temporary folder.

    python tools/generate_fixture.py --suite cnsa2 --openssl PATH --sha256 DIGEST fixtures/protocol-q-cnsa2-v1
"""
import argparse
import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from protocol_q.comparison import PAYLOAD, _identities
from protocol_q.delivery import identify, open_envelope, seal
from protocol_q.provider import PROFILES, Provider, suite_for


def generate(provider, suite, destination):
    entry = PROFILES[suite]
    destination.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="protocol-q-fixture-") as folder:
        signer, cert, key, recipient = _identities(provider, suite_for(entry), Path(folder))
        wire = seal(provider, PAYLOAD, recipient, cert, signer, suite)
        if open_envelope(provider, wire, recipient, cert, key, min_suite=suite) != PAYLOAD:
            raise ValueError("Recovery check failed")
        inner = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                              "-certfile", cert, "-noverify"], wire)
        shutil.copyfile(cert, destination / "sender.pem")
    # The temporary folder, and both private keys in it, are gone at this point.
    if identify(wire) != suite:
        raise ValueError("Fixture identifies as a different suite")
    (destination / "envelope.der").write_bytes(wire)
    manifest = {
        "profile": "protocol-q",
        "suite": suite,
        "payload_sha256": hashlib.sha256(PAYLOAD).hexdigest(),
        "signed_sha256": hashlib.sha256(wire).hexdigest(),
        "encrypted_sha256": hashlib.sha256(inner).hexdigest(),
        "generator_openssl": provider.version,
        "generator_openssl_sha256": provider.sha256,
        "scope": "Generated public fixture. Static outer signature and inner digest can be checked offline. "
                 "Private keys discarded after a recovery check.",
    }
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", choices=tuple(PROFILES), required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(json.dumps(generate(Provider(args.openssl, args.sha256), args.suite, args.destination), indent=2))
