"""NativeBackend checks that need no OpenSSL executable."""
import hashlib
import json
import os
import stat
import subprocess
import sys

import pytest

from protocol_q import native
from protocol_q.delivery import ProfileMismatch, deliver_file
from protocol_q.identity import IdentityError, enroll, fingerprint, resolve_peer
from protocol_q.native import NativeBackend, NativeRefusal

from native_helpers import (FIXTURE, RFC9936_KEK, RFC9936_KEM_OTHER_INFO, RFC9936_PLAINTEXT,
                            RFC9936_SHA256, RFC9936_SHARED_SECRET, RFC9936_SKI, Party, damaged)

NATIVE = NativeBackend()
HKDF_SHA256, AES128_WRAP = "1.2.840.113549.1.9.16.3.28", "2.16.840.1.101.3.4.1.5"


def _vector():
    wire = (FIXTURE / "envelope.der").read_bytes()
    assert hashlib.sha256(wire).hexdigest() == RFC9936_SHA256
    return wire


def _open_vector(wire):
    return native.open_auth_enveloped(
        wire, lambda rid: rid.getName() == "subjectKeyIdentifier" and bytes(rid["subjectKeyIdentifier"]) == RFC9936_SKI,
        lambda kem, kemct: (kem == "ML-KEM-512" or pytest.fail(kem)) and RFC9936_SHARED_SECRET)


# ------------------------------------------------------------ milestone: RFC 9936 Appendix C

def test_rfc9936_reference_layers():
    assert native._kem_info(AES128_WRAP, 16) == RFC9936_KEM_OTHER_INFO
    assert native._derive_kek(HKDF_SHA256, RFC9936_SHARED_SECRET, AES128_WRAP, 16) == RFC9936_KEK
    published = json.loads((FIXTURE / "manifest.json").read_text())["published_values_hex"]
    assert native.aes_key_unwrap(RFC9936_KEK, bytes.fromhex(published["wrapped_cek"])).hex() == published["cek"]


def test_rfc9936_reference_opens_and_modified_tag_refused():
    wire = _vector()
    assert _open_vector(wire) == RFC9936_PLAINTEXT
    with pytest.raises(native.InvalidTag):
        _open_vector(damaged(wire))   # the final byte is the last byte of the GCM tag


def test_rfc9936_ml_kem_512_is_reported_missing():
    # cryptography exposes ML-KEM-768 and -1024 only. Report, do not substitute.
    with pytest.raises(NativeRefusal, match="ML-KEM-512 is not available"):
        native.load_private_key(FIXTURE / "published-test-key.pem", native.ML_KEM)


# ------------------------------------------------------------ native round trip and refusals

@pytest.fixture(scope="module")
def parties(tmp_path_factory):
    root = tmp_path_factory.mktemp("native-parties")
    return Party(root / "alice", "alice"), Party(root / "bob", "bob"), Party(root / "mallory", "mallory")


def _seal(tmp_path, alice, bob, data=b"\x00\xffAtlas package bytes\x00"):
    clear, wire = tmp_path / "clear", tmp_path / "wire"
    clear.write_bytes(data)
    deliver_file(NATIVE, "seal", clear, wire, bob.enc_cert, alice.sign_cert, alice.sign_key,
                 sender_sha256=alice.sign_pin, recipient_sha256=bob.enc_pin)
    return clear, wire


def _open(tmp_path, wire_bytes, alice, bob, key=None, sender=None, name="out"):
    source, out = tmp_path / f"{name}.in", tmp_path / name
    source.write_bytes(wire_bytes)
    sender = sender or alice
    deliver_file(NATIVE, "open", source, out, bob.enc_cert, sender.sign_cert, key or bob.dec_key,
                 sender_sha256=sender.sign_pin, recipient_sha256=bob.enc_pin)
    return out


def test_native_round_trip_and_fresh_encryption(parties, tmp_path):
    alice, bob, _ = parties
    clear, wire = _seal(tmp_path, alice, bob)
    assert _open(tmp_path, wire.read_bytes(), alice, bob).read_bytes() == clear.read_bytes()
    (tmp_path / "again").mkdir()
    _, again = _seal(tmp_path / "again", alice, bob)
    assert again.read_bytes() != wire.read_bytes()


@pytest.mark.parametrize("control", ["changed_sender_signature", "wrong_trusted_sender",
                                     "changed_gcm_tag_with_valid_signature", "wrong_recipient_key",
                                     "existing_destination"])
def test_native_refusal_controls(parties, tmp_path, control):
    alice, bob, mallory = parties
    clear, wire = _seal(tmp_path, alice, bob)
    good = wire.read_bytes()
    out = tmp_path / "refused"
    if control == "changed_sender_signature":
        args = (damaged(good),)
        kwargs = {}
    elif control == "wrong_trusted_sender":
        args, kwargs = (good,), {"sender": mallory}
    elif control == "changed_gcm_tag_with_valid_signature":
        inner = NATIVE.verify_cms(good, alice.sign_cert)
        args, kwargs = (NATIVE.sign_cms(damaged(inner), alice.sign_cert, alice.sign_key),), {}
    elif control == "wrong_recipient_key":
        args, kwargs = (good,), {"key": mallory.dec_key}
    else:
        out.write_bytes(b"keep me")
        with pytest.raises(FileExistsError):
            _open(tmp_path, good, alice, bob, name="refused")
        assert out.read_bytes() == b"keep me"
        return
    with pytest.raises((NativeRefusal, ProfileMismatch, ValueError)):
        _open(tmp_path, *args, alice, bob, name="refused", **kwargs)
    assert not out.exists()


def test_native_refuses_embedded_authority(parties, tmp_path):
    """A message signed by Mallory is refused even when Mallory's certificate would match."""
    alice, bob, mallory = parties
    _, wire = _seal(tmp_path, mallory, bob)
    with pytest.raises(NativeRefusal, match="Signer is not the supplied certificate"):
        NATIVE.verify_cms(wire.read_bytes(), alice.sign_cert)


# ------------------------------------------------------------ identities

def test_key_files_are_private_and_fingerprint_is_signing_cert(parties):
    alice, _, _ = parties
    if os.name != "nt":
        assert stat.S_IMODE(alice.key.stat().st_mode) == 0o600
    assert fingerprint(alice.pem) == alice.sign_pin


def test_enroll_requires_matching_fingerprint(parties, tmp_path, monkeypatch):
    alice, bob, _ = parties
    monkeypatch.setenv("PROTOCOL_Q_HOME", str(tmp_path / "home"))
    with pytest.raises(IdentityError, match="mismatch"):
        enroll(bob.pem, alice.fingerprint)
    assert not (tmp_path / "home" / "peers" / "bob.pem").exists()
    with pytest.raises(IdentityError, match="nothing else|private key"):
        bad = tmp_path / "bob.pem"
        bad.write_bytes(bob.pem.read_bytes() + bob.key.read_bytes())
        enroll(bad, bob.fingerprint)
    name, stored = enroll(bob.pem, " ".join(bob.fingerprint[i:i + 4] for i in range(0, 64, 4)).upper())
    assert name == "bob" and resolve_peer("bob") == stored
    assert not list((tmp_path / "home" / "peers").glob("*.key"))
    with pytest.raises(FileExistsError):
        enroll(bob.pem, bob.fingerprint)
    stored.write_bytes(alice.pem.read_bytes())   # swapped after enrollment
    with pytest.raises(IdentityError, match="no longer matches"):
        resolve_peer("bob")


def test_bundle_with_foreign_encryption_cert_refused(parties, tmp_path):
    alice, bob, _ = parties
    mixed = tmp_path / "mixed.pem"
    mixed.write_bytes(alice.sign_cert.read_bytes() + bob.enc_cert.read_bytes())
    with pytest.raises(IdentityError, match="not issued by the signing key"):
        fingerprint(mixed)


def test_cli_commands_name_the_backend(tmp_path):
    env = {**os.environ, "PROTOCOL_Q_HOME": str(tmp_path / "home")}

    def q(*args, cwd, ok=True):
        p = subprocess.run([sys.executable, "-m", "protocol_q", *args], cwd=cwd, env=env,
                           capture_output=True, text=True, timeout=120)
        assert (p.returncode == 0) == ok, p.stderr
        return json.loads(p.stdout) if ok else p.stderr
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    fa = q("keygen", "--backend", "native", "--name", "alice", cwd=a)["fingerprint"]
    fb = q("keygen", "--backend", "native", "--name", "bob", cwd=b)["fingerprint"]
    (a / "bob.pem").write_bytes((b / "bob.pem").read_bytes())
    (b / "alice.pem").write_bytes((a / "alice.pem").read_bytes())
    assert "mismatch" in q("enroll", "bob.pem", "--expect", fa, cwd=a, ok=False)
    q("enroll", "bob.pem", "--expect", fb, cwd=a)
    (a / "r.txt").write_bytes(b"report")
    assert q("seal", "--backend", "native", "--to", "bob", "--key", "alice.key", "r.txt", "r.pq", cwd=a)["backend"] == "native"
    env["PROTOCOL_Q_HOME"] = str(tmp_path / "home-b")
    q("enroll", "alice.pem", "--expect", fa, cwd=b)
    (b / "r.pq").write_bytes((a / "r.pq").read_bytes())
    assert q("open", "--backend", "native", "--from", "alice", "--key", "bob.key", "r.pq", "r.txt", cwd=b)["backend"] == "native"
    assert (b / "r.txt").read_bytes() == b"report"
    assert "needs --openssl" in q("open", "--from", "alice", "--key", "bob.key", "r.pq", "x", cwd=b, ok=False)


def test_oversized_der_length_is_a_profile_refusal():
    """Fuzz finding: pyasn1 raised OverflowError past delivery.py's strict DER check."""
    from protocol_q.delivery import _check_outer
    with pytest.raises(ProfileMismatch):
        _check_outer(b"0\x89" + b"\xff" * 9 + b"\x00")


def test_pem_peer_needs_expect_and_enrolls_once(parties, tmp_path, monkeypatch):
    from protocol_q.identity import peer_for_transfer
    alice, bob, mallory = parties
    monkeypatch.setenv("PROTOCOL_Q_HOME", str(tmp_path / "home"))
    with pytest.raises(IdentityError, match="--expect"):
        peer_for_transfer(str(bob.pem), None)
    with pytest.raises(IdentityError, match="mismatch"):
        peer_for_transfer(str(bob.pem), mallory.fingerprint)
    assert not (tmp_path / "home" / "peers" / "bob.pem").exists()
    stored = peer_for_transfer(str(bob.pem), bob.fingerprint)
    assert peer_for_transfer("bob", None) == stored == peer_for_transfer(str(bob.pem), bob.fingerprint)
    impostor = tmp_path / "bob.pem"
    impostor.write_bytes(mallory.pem.read_bytes())
    with pytest.raises(IdentityError, match="already enrolled"):
        peer_for_transfer(str(impostor), mallory.fingerprint)


@pytest.mark.parametrize("field", ["signed_data", "signer_info"])
def test_unsigned_version_fields_cannot_be_changed(parties, tmp_path, field):
    """Exhaustive bit-flip finding: the version integers sit outside the ML-DSA signature."""
    alice, bob, _ = parties
    _, wire = _seal(tmp_path, alice, bob)
    data = bytearray(wire.read_bytes())
    offset = 25 if field == "signed_data" else data.index(b"\x02\x01\x01\x30", 30) + 2
    assert data[offset] == 1
    data[offset] = 3
    with pytest.raises(NativeRefusal, match="version"):
        NATIVE.verify_cms(bytes(data), alice.sign_cert)
