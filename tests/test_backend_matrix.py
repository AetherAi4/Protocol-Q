"""Both engines, both wire layouts, both suites: every cell must recover the exact file.

The OpenSSL engine is the referee. Keys are made by one engine and used by the other, so
this also checks that the two agree on key and certificate files."""
import itertools

import pytest

from protocol_q.backend import AUTH_ENVELOPED, OpenSSLBackend
from protocol_q.delivery import ProfileMismatch, deliver_file, identify
from protocol_q.native import NativeBackend, NativeRefusal
from protocol_q.provider import profile as suite_entry

from native_helpers import Party

PAYLOAD = b"\x00engine, layout and suite control\xff\n"
ENGINES, LAYOUTS, SUITES = ("openssl", "native"), ("v1", "v2"), ("v1", "cnsa2")


@pytest.fixture(scope="module")
def engines(provider):
    return {"openssl": OpenSSLBackend(provider), "native": NativeBackend()}


@pytest.fixture(scope="module")
def parties(provider, tmp_path_factory):
    """Per suite: Alice's keys come from the native engine, Bob's and Mallory's from OpenSSL."""
    out = {}
    for suite in SUITES:
        root = tmp_path_factory.mktemp(f"parties-{suite}")
        out[suite] = {
            "alice": Party(root / "alice", "alice", "native", None, suite),
            "bob": Party(root / "bob", "bob", "openssl", provider, suite),
            "mallory": Party(root / "mallory", "mallory", "openssl", provider, suite),
        }
    return out


def _seal(engine, folder, who, layout, suite):
    clear, wire = folder / "clear", folder / "wire"
    clear.write_bytes(PAYLOAD)
    a, b = who["alice"], who["bob"]
    deliver_file(engine, "seal", clear, wire, b.enc_cert, a.sign_cert, a.sign_key,
                 sender_sha256=a.sign_pin, recipient_sha256=b.enc_pin, profile=layout, suite=suite)
    return wire


def _open(engine, folder, wire, who, layout, sender=None, min_suite=None):
    sender = sender or who["alice"]
    b = who["bob"]
    out = folder / "out"
    deliver_file(engine, "open", wire, out, b.enc_cert, sender.sign_cert, b.dec_key,
                 sender_sha256=sender.sign_pin, recipient_sha256=b.enc_pin, profile=layout,
                 min_suite=min_suite)
    return out


@pytest.mark.parametrize("sealer,opener,layout,suite",
                         list(itertools.product(ENGINES, ENGINES, LAYOUTS, SUITES)))
def test_every_cell_recovers_the_exact_file(engines, parties, tmp_path, sealer, opener, layout, suite):
    who = parties[suite]
    wire = _seal(engines[sealer], tmp_path, who, layout, suite)
    assert identify(wire.read_bytes(), v2=layout == "v2") == suite
    assert _open(engines[opener], tmp_path, wire, who, layout, min_suite=suite).read_bytes() == PAYLOAD


@pytest.mark.parametrize("opener,layout", list(itertools.product(ENGINES, LAYOUTS)))
def test_minimum_suite_holds_on_both_engines(engines, parties, tmp_path, opener, layout):
    who = parties["v1"]
    wire = _seal(engines["native"], tmp_path, who, layout, "v1")
    with pytest.raises(ProfileMismatch, match="below the required minimum"):
        _open(engines[opener], tmp_path, wire, who, layout, min_suite="cnsa2")
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("opener,suite", list(itertools.product(ENGINES, SUITES)))
def test_layout_v2_refuses_a_re_signed_envelope_on_both_engines(engines, parties, tmp_path, opener, suite):
    """Mallory strips Alice's signature and signs the same ciphertext herself."""
    who = parties[suite]
    wire = _seal(engines["native"], tmp_path, who, "v2", suite)
    m = who["mallory"]
    inner = engines["openssl"].verify_cms(wire.read_bytes(), who["alice"].sign_cert)
    forged = tmp_path / "forged"
    forged.write_bytes(engines["openssl"].sign_cms(inner, m.sign_cert, m.sign_key,
                                                   suite_entry(suite), AUTH_ENVELOPED))
    with pytest.raises(ProfileMismatch, match="Protected sender fingerprint mismatch"):
        _open(engines[opener], tmp_path, forged, who, "v2", sender=m)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("opener", ENGINES)
def test_a_changed_byte_is_refused_in_every_layout_and_suite(engines, parties, tmp_path, opener):
    for layout, suite in itertools.product(LAYOUTS, SUITES):
        folder = tmp_path / f"{layout}-{suite}"
        folder.mkdir()
        wire = _seal(engines["native"], folder, parties[suite], layout, suite)
        data = bytearray(wire.read_bytes())
        data[len(data) // 2] ^= 1
        wire.write_bytes(bytes(data))
        with pytest.raises((ProfileMismatch, NativeRefusal, RuntimeError, ValueError)):
            _open(engines[opener], folder, wire, parties[suite], layout)
        assert not (folder / "out").exists()


def _with_versions(wire, signed_version=None, signer_version=None):
    """Re-encode an envelope with a changed version field. Neither field is under the signature."""
    from pyasn1.codec.der import decoder, encoder
    from pyasn1_alt_modules import rfc5652
    info, _ = decoder.decode(wire, asn1Spec=rfc5652.ContentInfo())
    signed, _ = decoder.decode(info["content"], asn1Spec=rfc5652.SignedData())
    if signed_version is not None:
        signed["version"] = signed_version
    if signer_version is not None:
        signed["signerInfos"][0]["version"] = signer_version
    info["content"] = encoder.encode(signed)
    return encoder.encode(info)


@pytest.mark.parametrize("opener", ENGINES)
@pytest.mark.parametrize("change", [{"signed_version": 3}, {"signed_version": 4}, {"signer_version": 3}])
def test_changed_version_fields_are_refused_on_both_engines(engines, parties, tmp_path, opener, change):
    """Regression: the OpenSSL engine opened an envelope whose unsigned version fields were altered."""
    who = parties["v1"]
    wire = _seal(engines["openssl"], tmp_path, who, "v1", "v1")
    wire.write_bytes(_with_versions(wire.read_bytes(), **change))
    with pytest.raises((ProfileMismatch, NativeRefusal)):
        _open(engines[opener], tmp_path, wire, who, "v1")
    assert not (tmp_path / "out").exists()
