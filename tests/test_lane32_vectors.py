"""Lane 32 public fixed vectors and the RFC 9814 digest check.

The envelope vectors publish the recipient's test key, so they are opened here end to end on every
engine that has the suite, and the recovered bytes are compared with the manifest."""
import hashlib
import json
from pathlib import Path

import pytest

from protocol_q.backend import OpenSSLBackend
from protocol_q.delivery import ProfileMismatch, deliver_file, identify
from protocol_q.native import NativeBackend
from protocol_q.provider import PROFILES, SHA512, SLH_DSA_SHA2_192S
from protocol_q.psk import PskError, load, unwrap

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
ENVELOPES = ("protocol-q-slh192-v1", "protocol-q-slh192-v2", "protocol-q-psk-v2")


def manifest(name):
    return json.loads((FIXTURES / name / "manifest.json").read_text(encoding="utf-8"))


def files(name):
    m = manifest(name)
    return m, {k: FIXTURES / name / v for k, v in m["files"].items()}


@pytest.mark.parametrize("name", ENVELOPES)
def test_vector_files_match_their_manifest(name):
    m, paths = files(name)
    for key, path in paths.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == m["sha256"][key], key
    assert bytes.fromhex(m["payload_hex"]) and hashlib.sha256(bytes.fromhex(m["payload_hex"])).hexdigest() \
        == m["payload_sha256"]
    assert identify(paths["envelope"].read_bytes(), v2=m["layout"] != "v1") == m["suite"]
    assert "TEST-ONLY" in m["files"]["recipient_key"]


def _open(engine, name, tmp_path, psk="from-manifest"):
    m, paths = files(name)
    key = (load(paths["psk"]) if "psk" in paths else None) if psk == "from-manifest" else psk
    out = tmp_path / "out"
    deliver_file(engine, "open", paths["envelope"], out, paths["recipient_cert"], paths["sender_cert"],
                 paths["recipient_key"], sender_sha256=m["sender_pin"], recipient_sha256=m["recipient_pin"],
                 profile="v1" if m["layout"] == "v1" else "v2", min_suite=m["suite"], psk=key)
    return out


@pytest.mark.parametrize("name", ENVELOPES)
def test_vector_opens_to_the_published_payload_openssl(provider, tmp_path, name):
    assert _open(OpenSSLBackend(provider), name, tmp_path).read_bytes() == bytes.fromhex(manifest(name)["payload_hex"])


@pytest.mark.parametrize("name", ENVELOPES)
def test_vector_on_the_native_engine(tmp_path, name):
    if manifest(name)["suite"] == "slh192":
        with pytest.raises(ProfileMismatch, match="needs --backend openssl"):
            _open(NativeBackend(), name, tmp_path)
        assert not (tmp_path / "out").exists()
    else:
        assert _open(NativeBackend(), name, tmp_path).read_bytes() == bytes.fromhex(manifest(name)["payload_hex"])


def test_psk_vector_refuses_without_its_key(tmp_path):
    with pytest.raises(ProfileMismatch, match="pre-shared key layer"):
        _open(NativeBackend(), "protocol-q-psk-v2", tmp_path, psk=None)
    with pytest.raises(PskError):
        _open(NativeBackend(), "protocol-q-psk-v2", tmp_path, psk=bytes(32))
    assert not (tmp_path / "out").exists()


def test_psk_layer_known_answers():
    doc = json.loads((FIXTURES / "psk-layer-kat.json").read_text(encoding="utf-8"))
    assert len(doc["cases"]) == 5
    layers = set()
    for case in doc["cases"]:
        b = {k: bytes.fromhex(v) for k, v in case.items() if k != "name"}
        assert unwrap(b["key"], b["layer"], b["sender_pin"], b["recipient_pin"]) == b["plaintext"], case["name"]
        assert len(b["layer"]) == 32 + 12 + len(b["plaintext"]) + 16
        with pytest.raises(PskError):
            unwrap(b["key"], b["layer"], b["recipient_pin"], b["sender_pin"])
        layers.add(case["layer"])
    assert len(layers) == len(doc["cases"])


def test_slh192_digest_pin_matches_rfc9814_table():
    """REFERENCE: RFC 9814 (July 2025) section 4, digestAlgorithm table: id-slh-dsa-sha2-192s -> SHA-512.
    SHA-512 is 2.16.840.1.101.3.4.2.3 (RFC 5754 section 2.4); id-slh-dsa-sha2-192s is
    2.16.840.1.101.3.4.3.22 (RFC 9814 section 3)."""
    entry = PROFILES["slh192"]
    assert entry.signature_oid == SLH_DSA_SHA2_192S == "2.16.840.1.101.3.4.3.22"
    assert entry.digest_oid == SHA512 == "2.16.840.1.101.3.4.2.3"
    assert entry.signing_options == ("-md", "sha512")
