"""Q05 detached content and manifest receipts with disposable native identities."""
import base64
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path

import pytest

from native_helpers import Party
from protocol_q import custody, identity, keys
from protocol_q.sdk import Peer, StorageRefused
from protocol_q.signatures import SignaturePolicy, SignatureRefused, manifest_bytes


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


@pytest.fixture
def author(tmp_path):
    return Party(tmp_path / "alice", "alice")


def policy(party, suite="v1"):
    return SignaturePolicy(Peer(party.sign_cert, party.sign_pin.upper()), "package.release", suite)


@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
@pytest.mark.parametrize("kind", ["content", "manifest"])
def test_pinned_openssl_both_directions(provider, tmp_path, suite, kind):
    party = Party(tmp_path / "writer", "writer", suite=suite)
    rule = policy(party, suite)
    artifacts = {"bundle.zip": b"fixture\0\xff"}
    if kind == "content":
        data = artifacts["bundle.zip"]
        wire = rule.sign_bytes(data, party.sign_key)
    else:
        data = manifest_bytes(artifacts)
        wire = rule.sign_manifest(data, artifacts, party.sign_key)
    doc = json.loads(wire)
    expected = {"kind": kind, "purpose": "package.release", "signer_sha256": party.sign_pin,
                "size": len(data), "suite": suite, "schema": "protocol-q/detached/v1",
                "sha512": hashlib.sha512(data).hexdigest()}
    assert doc["claims"] == expected
    message, sig = tmp_path / "claims", tmp_path / "signature"
    message.write_bytes(encode(expected))
    sig.write_bytes(base64.b64decode(doc["signature"], validate=True))
    params = ["-rawin", "-in", message, "-pkeyopt",
              f"context-string:protocol-q/detached/v1/{kind}/package.release"]
    verify = ["pkeyutl", "-verify", "-certin", "-inkey", party.sign_cert, "-sigfile", sig]
    provider.run(verify + params)
    assert provider.invoke(verify + params[:-1] + [params[-1] + ".wrong"]).returncode != 0
    signed = provider.run(["pkeyutl", "-sign", "-inkey", party.sign_key, *params])
    doc["signature"] = base64.b64encode(signed).decode("ascii")
    other = encode(doc)
    result = (rule.verify_bytes(data, other) if kind == "content"
              else rule.verify_manifest(data, artifacts, other))
    assert result.signer_sha256 == party.sign_pin and result.kind == kind
    assert result.receipt_sha256 == hashlib.sha256(other).hexdigest()


@pytest.mark.parametrize("data", [b"", b"binary\0\xff\r\n" * 20000])
def test_file_and_memory_agree(tmp_path, author, data):
    rule = policy(author)
    source, receipt = tmp_path / "payload", tmp_path / "receipt"
    source.write_bytes(data)
    rule.sign_file(source, receipt, author.sign_key)
    wire = receipt.read_bytes()
    result = rule.verify_bytes(data, wire)
    assert result.size == len(data)
    assert result.sha512 == hashlib.sha512(data).hexdigest()
    if os.name != "nt":
        assert receipt.stat().st_mode & 0o777 == 0o600
    with pytest.raises(StorageRefused):
        rule.sign_file(source, receipt, author.sign_key)
    assert receipt.read_bytes() == wire
    receipt.write_bytes(rule.sign_bytes(data, author.sign_key))
    assert rule.verify_file(source, receipt).sha512 == result.sha512
    source.write_bytes(data + b"\x00")
    with pytest.raises(SignatureRefused):
        rule.verify_file(source, receipt)


def test_purpose_kind_pin_and_encoding_are_bound(tmp_path, author):
    rule = policy(author)
    data = b"opaque content"
    wire = rule.sign_bytes(data, author.sign_key)
    other = Party(tmp_path / "other", "other")
    for mismatched in (replace(rule, purpose="package.test"), policy(other),
                       replace(rule, suite="cnsa2"),
                       replace(rule, signer=Peer(author.sign_cert, "0" * 64))):
        with pytest.raises(SignatureRefused):
            mismatched.verify_bytes(data, wire)
    for field, value in [("purpose", "package.test"), ("kind", "manifest"), ("size", True),
                         ("suite", "cnsa2"), ("sha512", "0" * 128),
                         ("schema", "protocol-q/detached/v2"), ("extra", "unexpected")]:
        doc = json.loads(wire)
        doc["claims"][field] = value
        with pytest.raises(SignatureRefused):
            rule.verify_bytes(data, encode(doc))
        if field == "purpose":
            with pytest.raises(SignatureRefused):
                replace(rule, purpose=value).verify_bytes(data, encode(doc))
    doc = json.loads(wire)
    signature = base64.b64decode(doc["signature"])
    for changed in (b"", b"bad", signature[:-1], bytes([signature[0] ^ 1]) + signature[1:]):
        doc["signature"] = base64.b64encode(changed).decode()
        with pytest.raises(SignatureRefused):
            rule.verify_bytes(data, encode(doc))
    for changed in (wire + b"\n", wire[:-1], wire + wire, b"{}", bytes(8193),
                    wire.replace(b'"claims":', b'"claims":{},"claims":'),
                    wire.replace(b'"signature":"', b'"signature":"!')):
        with pytest.raises(SignatureRefused):
            rule.verify_bytes(data, changed)


def test_invalid_policy_and_key_no_output(tmp_path, author):
    rule = policy(author)
    for purpose in ("", "A", "a/b", "x\0y", "a" * 65, "a\n", None):
        with pytest.raises(SignatureRefused):
            replace(rule, purpose=purpose)
    with pytest.raises(SignatureRefused):
        replace(rule, suite="slh192")
    other = Party(tmp_path / "other", "other")
    source, receipt = tmp_path / "source", tmp_path / "output"
    source.write_bytes(b"fixture")
    for candidate, key in [(rule, other.sign_key), (rule, author.dec_key), (rule, author.key),
                           (replace(rule, suite="cnsa2"), author.sign_key),
                           (replace(rule, signer=Peer(author.enc_cert, author.enc_pin)), author.sign_key),
                           (replace(rule, signer=Peer(author.sign_cert, "0" * 64)), author.sign_key)]:
        with pytest.raises(SignatureRefused):
            candidate.sign_file(source, receipt, key)
        assert not receipt.exists()
    with pytest.raises(StorageRefused):
        rule.sign_file(source, receipt, tmp_path / "missing")
    assert not receipt.exists()


def test_manifest_binds_exact_artifact_set_and_kind(tmp_path, author):
    rule = policy(author)
    path, manifest, output = tmp_path / "actual", tmp_path / "manifest", tmp_path / "receipt"
    path.write_bytes(b"zip")
    artifacts = {"readme": b"text", "bundle.zip": path}
    data = manifest_bytes(artifacts)
    assert data == manifest_bytes({"bundle.zip": b"zip", "readme": b"text"})
    assert json.loads(data)["artifacts"][0] == {
        "name": "bundle.zip", "size": 3, "sha512": hashlib.sha512(b"zip").hexdigest()}
    manifest.write_bytes(data)
    wire = rule.sign_manifest(manifest, artifacts, author.sign_key, output=output)
    assert wire == output.read_bytes()
    assert rule.verify_manifest(manifest, artifacts, output).kind == "manifest"
    with pytest.raises(SignatureRefused):
        rule.verify_bytes(data, wire)
    with pytest.raises(SignatureRefused):
        rule.verify_manifest(data, artifacts, rule.sign_bytes(data, author.sign_key))
    with pytest.raises(SignatureRefused):
        rule.verify_manifest(data + b" ", artifacts, wire)
    path.write_bytes(b"ZIP")
    refused = tmp_path / "refused"
    for changed in (artifacts, {"bundle.zip": b"zip"}, {**artifacts, "more": b""},
                    {"readme": b"zip", "bundle.zip": b"text"},
                    {"readme": b"text", "renamed": b"zip"}):
        with pytest.raises(SignatureRefused):
            rule.verify_manifest(manifest, changed, wire)
        with pytest.raises(SignatureRefused):
            rule.sign_manifest(manifest, changed, author.sign_key, output=refused)
        assert not refused.exists()


def test_manifest_rejects_ambiguous_names_and_excess():
    for name in ("", ".", "..", "../escape", "/a", "a/b", "a\\b", "A", "a\0", "a" * 129):
        with pytest.raises(SignatureRefused):
            manifest_bytes({name: b"fixture"})
    for invalid in ({}, {"a": bytearray(2)}, {str(i): b"" for i in range(129)}):
        with pytest.raises(SignatureRefused):
            manifest_bytes(invalid)


def test_password_identity_and_pin_before_unlock(tmp_path):
    password = b"test fixture only"
    record = tmp_path / "record"
    pin = keys.create_identity("alice", record, password)
    ref = keys.PasswordIdentity(record, pin, lambda: password)
    public = tmp_path / "public"
    public.write_bytes(ref.public_bundle())
    rule = SignaturePolicy(Peer(*identity.single_cert(public, "sign", tmp_path)), "release")
    wire = rule.sign_bytes(b"test", ref)
    assert rule.verify_bytes(b"test", wire).purpose == "release"
    output = tmp_path / "out"
    with pytest.raises(SignatureRefused):
        rule.sign_file(public, output, replace(ref, get_password=lambda: b"wrong"))
    bad = replace(rule, signer=Peer(rule.signer.certificate, "0" * 64))
    with pytest.raises(SignatureRefused):
        bad.sign_file(public, output, replace(ref, get_password=lambda: pytest.fail("early unlock")))
    assert not output.exists() and not list(tmp_path.glob("*.key"))


def test_simulated_custody_identity(tmp_path, author, monkeypatch):
    # Substitute only the DPAPI call. This test makes no Windows isolation claim.
    token = os.urandom(32)
    secret = author.key.read_bytes()

    def substitute(data, entropy, scope, *, protect):
        assert scope is custody.Scope.CURRENT_USER
        assert data == (secret if protect else token)
        return token if protect else secret

    monkeypatch.setattr(custody, "_dpapi", substitute)
    record = tmp_path / "record"
    pin = custody.migrate_identity(author.key, author.pem, record)
    ref = custody.ProtectedIdentity(record, pin, author.pem)
    author.key.unlink()
    author.sign_key.unlink()
    rule = policy(author)
    wire = rule.sign_bytes(b"fixture", ref)
    assert rule.verify_bytes(b"fixture", wire).signer_sha256 == author.sign_pin


@pytest.mark.parametrize("name,expected", [
    ("v1-content.json", "86a2b71c32d01006d956a50d6f3a842490e7ea28111a56f71b8021f98badc6eb"),
    ("cnsa2-manifest.json", "4f01fa28e989a34a901eb9e00bd76d96a73381f0b79d051a48a7e6074b226d4d"),
])
def test_fixed_public_vectors(tmp_path, name, expected):
    raw = (Path(__file__).resolve().parents[1] / "fixtures" / "detached" / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == expected
    doc = json.loads(raw)
    leaf = tmp_path / "author.pem"
    leaf.write_bytes(doc["certificate_pem"].encode("ascii"))
    rule = SignaturePolicy(Peer(leaf, doc["signer_sha256"]), doc["purpose"], doc["suite"])
    wire = doc["receipt_ascii"].encode("ascii")
    data = base64.b64decode(doc["payload_base64"], validate=True)
    if doc["kind"] == "content":
        result = rule.verify_bytes(data, wire)
    else:
        artifacts = {key: base64.b64decode(value, validate=True)
                     for key, value in doc["artifacts_base64"].items()}
        assert manifest_bytes(artifacts) == data
        result = rule.verify_manifest(data, artifacts, wire)
    assert result.kind == doc["kind"] and result.sha512 == hashlib.sha512(data).hexdigest()
