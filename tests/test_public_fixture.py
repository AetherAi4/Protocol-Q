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


CNSA2_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "protocol-q-cnsa2-v1"


def test_cnsa2_fixture_manifest_and_structure():
    from protocol_q.delivery import identify
    manifest = json.loads((CNSA2_FIXTURE / "manifest.json").read_text(encoding="utf-8"))
    wire = (CNSA2_FIXTURE / "envelope.der").read_bytes()
    assert manifest["suite"] == "cnsa2"
    assert hashlib.sha256(wire).hexdigest() == manifest["signed_sha256"]
    assert hashlib.sha256(PAYLOAD).hexdigest() == manifest["payload_sha256"]
    # Offline known answer: the frozen structure matches the cnsa2 table exactly.
    assert identify(wire) == "cnsa2"


def test_frozen_cnsa2_signature(provider):
    manifest = json.loads((CNSA2_FIXTURE / "manifest.json").read_text(encoding="utf-8"))
    wire = (CNSA2_FIXTURE / "envelope.der").read_bytes()
    inner = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                          "-certfile", CNSA2_FIXTURE / "sender.pem", "-noverify"], wire)
    assert hashlib.sha256(inner).hexdigest() == manifest["encrypted_sha256"]
    # The v1 sender certificate must not verify the cnsa2 vector.
    assert provider.invoke(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                            "-certfile", FIXTURE / "sender.pem", "-noverify"], wire).returncode != 0
