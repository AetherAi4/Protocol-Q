import hashlib
import json
from pathlib import Path

from protocol_q.comparison import PAYLOAD

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "protocol-q-v1"


def test_fixture_manifest():
    manifest = json.loads((FIXTURE / "manifest.json").read_text(encoding="utf-8"))
    assert hashlib.sha256((FIXTURE / "envelope.der").read_bytes()).hexdigest() == manifest["signed_sha256"]
    assert hashlib.sha256(PAYLOAD).hexdigest() == manifest["payload_sha256"]


def test_frozen_mldsa_signature(provider):
    manifest = json.loads((FIXTURE / "manifest.json").read_text(encoding="utf-8"))
    wire = (FIXTURE / "envelope.der").read_bytes()
    inner = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                          "-certfile", FIXTURE / "sender.pem", "-noverify"], wire)
    assert hashlib.sha256(inner).hexdigest() == manifest["encrypted_sha256"]
