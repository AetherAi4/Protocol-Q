"""Differential matrix: NativeBackend against the qualified OpenSSL backend and Bouncy Castle.

OpenSSL cells need PROTOCOL_Q_OPENSSL / PROTOCOL_Q_OPENSSL_SHA256 (the `provider` fixture).
Bouncy Castle cells also need BC_CLASSPATH: the compiled tests/interop/CmsPeer.class folder plus
the three pinned Bouncy Castle 1.87 JARs.
"""
import os
import subprocess

import pytest

from protocol_q.backend import OpenSSLBackend
from protocol_q.comparison import BASELINES, PRIMARY, _identities
from protocol_q.delivery import ProfileMismatch, deliver_file
from protocol_q.identity import single_cert
from protocol_q.native import NativeBackend, NativeRefusal

from native_helpers import FIXTURE, RFC9936_SHARED_SECRET, Party, damaged

NATIVE = NativeBackend()
PAYLOADS = (b"", b"\x00\xffAtlas package bytes\x00", os.urandom(70000))


class OpenSSLParty:
    """RC4-style identity made by OpenSSL: seed+expanded keys, one certificate per file."""

    def __init__(self, provider, folder, suite=PRIMARY):
        folder.mkdir(parents=True, exist_ok=True)
        self.sign_key, self.sign_cert, self.dec_key, self.enc_cert = _identities(provider, suite, folder)
        self.sign_pin = self.enc_pin = None


@pytest.fixture(scope="module", params=["openssl-identities", "native-identities", "openssl-keygen"])
def people(request, provider, tmp_path_factory):
    root = tmp_path_factory.mktemp(request.param)
    if request.param == "openssl-identities":
        # _identities makes the recipient certificate under the sender's key, as RC4 does.
        p = OpenSSLParty(provider, root / "pair")
        return p, p
    backend = "native" if request.param == "native-identities" else "openssl"
    return (Party(root / "alice", "alice", backend, provider),
            Party(root / "bob", "bob", backend, provider))


def _engine(name, provider):
    return NATIVE if name == "native" else OpenSSLBackend(provider)


@pytest.mark.parametrize("sealer,opener", [("native", "openssl"), ("openssl", "native"), ("native", "native")])
@pytest.mark.parametrize("payload", PAYLOADS, ids=("empty", "binary", "70k"))
def test_differential(provider, people, tmp_path, sealer, opener, payload):
    alice, bob = people
    clear, wire, out = tmp_path / "clear", tmp_path / "wire", tmp_path / "out"
    clear.write_bytes(payload)
    pins = {"sender_sha256": alice.sign_pin, "recipient_sha256": bob.enc_pin}
    deliver_file(_engine(sealer, provider), "seal", clear, wire, bob.enc_cert, alice.sign_cert,
                 alice.sign_key, **pins)
    deliver_file(_engine(opener, provider), "open", wire, out, bob.enc_cert, alice.sign_cert,
                 bob.dec_key, **pins)
    assert out.read_bytes() == payload


def test_native_refuses_signed_classical_inner(provider, tmp_path):
    classic = tmp_path / "classic"
    classic.mkdir()
    _, _, rsa_key, rsa_recipient = _identities(provider, BASELINES[0], classic)
    signer, cert, _, _ = _identities(provider, PRIMARY, tmp_path)
    inner = provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                          "-recip", rsa_recipient, *BASELINES[0].recipient_options], b"public control")
    wire = provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-outform", "DER",
                         "-signer", cert, "-inkey", signer], inner)
    source, output = tmp_path / "wire", tmp_path / "output"
    source.write_bytes(wire)
    with pytest.raises(ProfileMismatch):
        deliver_file(NATIVE, "open", source, output, rsa_recipient, cert, rsa_key)
    assert not output.exists()


@pytest.mark.parametrize("control", ["changed_sender_signature", "wrong_trusted_sender",
                                     "changed_gcm_tag_with_valid_signature", "wrong_recipient_key"])
def test_native_opener_refuses_openssl_controls(provider, tmp_path, control):
    """The RC4 comparison controls, with OpenSSL producing the bad input and Native judging it."""
    signer, cert, rkey, rcert = _identities(provider, PRIMARY, tmp_path)
    wire = OpenSSLBackend(provider).sign_cms(
        OpenSSLBackend(provider).encrypt_cms(b"public control", rcert), cert, signer)
    other = tmp_path / "other"
    other.mkdir()
    o_signer, o_cert, o_rkey, _ = _identities(provider, PRIMARY, other)
    sender, key = cert, rkey
    if control == "changed_sender_signature":
        wire = damaged(wire)
    elif control == "wrong_trusted_sender":
        sender = o_cert
    elif control == "changed_gcm_tag_with_valid_signature":
        inner = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                              "-certfile", cert, "-noverify"], wire)
        wire = OpenSSLBackend(provider).sign_cms(damaged(inner), cert, signer)
    else:
        key = o_rkey
    source, out = tmp_path / "wire", tmp_path / "out"
    source.write_bytes(wire)
    with pytest.raises((NativeRefusal, ProfileMismatch)):
        deliver_file(NATIVE, "open", source, out, rcert, sender, key)
    assert not out.exists()


def test_rfc9936_shared_secret_agrees_with_openssl(provider, tmp_path):
    """ML-KEM-512 is missing from cryptography, so the one layer Native cannot run on the
    reference vector is cross-checked here: the pinned OpenSSL decapsulates the vector's kemct
    and must produce the RFC's published shared secret, which test_native then carries through
    Native's KDF, unwrap and AES-GCM."""
    from pyasn1.codec.der import decoder
    from pyasn1_alt_modules import rfc5083, rfc5652, rfc9629
    ci, _ = decoder.decode((FIXTURE / "envelope.der").read_bytes(), asn1Spec=rfc5652.ContentInfo())
    env, _ = decoder.decode(ci["content"], asn1Spec=rfc5083.AuthEnvelopedData())
    kemri, _ = decoder.decode(env["recipientInfos"][0]["ori"]["oriValue"], asn1Spec=rfc9629.KEMRecipientInfo())
    ct, ss = tmp_path / "ct", tmp_path / "ss"
    ct.write_bytes(bytes(kemri["kemct"]))
    provider.run(["pkeyutl", "-decap", "-inkey", FIXTURE / "published-test-key.pem", "-in", ct, "-secret", ss])
    assert ss.read_bytes() == RFC9936_SHARED_SECRET


# ------------------------------------------------------------ Bouncy Castle

@pytest.fixture(scope="module")
def bc_classpath():
    path = os.environ.get("BC_CLASSPATH")
    if not path:
        pytest.skip("Set BC_CLASSPATH (compiled CmsPeer + Bouncy Castle 1.87 JARs) for BC cells")
    return path


@pytest.mark.parametrize("direction", ["native-seals-bc-opens", "bc-seals-native-opens"])
def test_bouncy_castle(provider, bc_classpath, tmp_path, direction):
    signer, cert, rkey, rcert = _identities(provider, PRIMARY, tmp_path)
    clear, wire, out = tmp_path / "clear", tmp_path / "wire", tmp_path / "out"
    clear.write_bytes(os.urandom(4096))
    java = ["java", "-Xmx256m", "-cp", bc_classpath, "CmsPeer"]
    if direction == "native-seals-bc-opens":
        deliver_file(NATIVE, "seal", clear, wire, rcert, cert, signer)
        subprocess.run([*java, "open", rcert, cert, rkey, wire, out], check=True, timeout=120)
    else:
        subprocess.run([*java, "seal", rcert, cert, signer, clear, wire], check=True, timeout=120)
        deliver_file(NATIVE, "open", wire, out, rcert, cert, rkey)
    assert out.read_bytes() == clear.read_bytes()
