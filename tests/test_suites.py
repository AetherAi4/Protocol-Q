"""Named suites: round trips, downgrade and mixed-suite refusals, each proven against a loosened checker."""
import dataclasses

import pytest

from protocol_q import delivery, provider as table
from protocol_q.comparison import CNSA2, PRIMARY, _identities
from protocol_q.delivery import ProfileMismatch, deliver_file, identify

PAYLOAD = b"\x00Protocol-Q suite control\xff\n"


@pytest.fixture(scope="module")
def ids(provider, tmp_path_factory):
    out = {}
    for suite in (PRIMARY, CNSA2):
        folder = tmp_path_factory.mktemp(suite.name)
        signer, cert, key, recipient = _identities(provider, suite, folder)
        out[suite.name] = {"signer": signer, "cert": cert, "key": key, "recipient": recipient}
    return out


def _v1(ids):
    return ids[PRIMARY.name]


def _c2(ids):
    return ids[CNSA2.name]


def _build(provider, recipient, kdf, signer, cert, md=None):
    inner = provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm", "-aes256-wrap",
                          "-recip", recipient, "-recip_kdf", kdf], PAYLOAD)
    options = ["-md", md] if md else []
    return provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap", "-outform", "DER",
                         "-signer", cert, "-inkey", signer, *options], inner)


def _open(provider, tmp_path, wire, recipient, cert, key, min_suite=None):
    source, output = tmp_path / "wire", tmp_path / "out"
    for path in (source, output):
        if path.exists():
            path.unlink()
    source.write_bytes(wire)
    deliver_file(provider, "open", source, output, recipient, cert, key, min_suite=min_suite)
    return output


@pytest.mark.parametrize("name", ["v1", "cnsa2"])
def test_round_trip_per_suite(provider, ids, tmp_path, name):
    peer = ids[PRIMARY.name if name == "v1" else CNSA2.name]
    clear, wire, out = tmp_path / "clear", tmp_path / "wire", tmp_path / "out"
    clear.write_bytes(PAYLOAD)
    deliver_file(provider, "seal", clear, wire, peer["recipient"], peer["cert"], peer["signer"], suite=name)
    assert identify(wire.read_bytes()) == name
    deliver_file(provider, "open", wire, out, peer["recipient"], peer["cert"], peer["key"], min_suite=name)
    assert out.read_bytes() == PAYLOAD


def test_cnsa2_wire_identifiers(provider, ids, tmp_path):
    peer = _c2(ids)
    clear, wire = tmp_path / "clear", tmp_path / "wire"
    clear.write_bytes(PAYLOAD)
    deliver_file(provider, "seal", clear, wire, peer["recipient"], peer["cert"], peer["signer"], suite="cnsa2")
    printed = provider.run(["cms", "-cmsout", "-print", "-inform", "DER"], wire.read_bytes()).decode()
    inner = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern", "-certfile", peer["cert"],
                          "-noverify"], wire.read_bytes())
    printed += provider.run(["cms", "-cmsout", "-print", "-inform", "DER"], inner).decode()
    for oid in (table.ML_DSA_87, table.SHA512, table.ML_KEM_1024, table.HKDF_SHA384, table.AES256_WRAP,
                table.AES256_GCM):
        assert oid in printed
    for oid in (table.ML_DSA_65, table.ML_KEM_768, table.HKDF_SHA256, "2.16.840.1.101.3.4.2.12"):
        assert oid not in printed


# Each control: (envelope factory, keys used to open, min_suite, loosening applied via monkeypatch).
def _loosen_same_suite(monkeypatch):
    monkeypatch.setattr(delivery, "_same_suite", lambda outer, inner: outer)


def _loosen_field(name, **changes):
    def apply(monkeypatch):
        monkeypatch.setitem(table.PROFILES, name, dataclasses.replace(table.PROFILES[name], **changes))
    return apply


CONTROLS = {
    "downgrade_v1_with_min_cnsa2": (
        lambda p, i: _build(p, _v1(i)["recipient"], "HKDF-SHA256", _v1(i)["signer"], _v1(i)["cert"]),
        "v1", "cnsa2", None),
    "mixed_mlkem1024_under_mldsa65": (
        lambda p, i: _build(p, _c2(i)["recipient"], "HKDF-SHA384", _v1(i)["signer"], _v1(i)["cert"]),
        ("cnsa2", "v1"), None, _loosen_same_suite),
    "mixed_mlkem768_under_mldsa87": (
        lambda p, i: _build(p, _v1(i)["recipient"], "HKDF-SHA256", _c2(i)["signer"], _c2(i)["cert"], "sha512"),
        ("v1", "cnsa2"), None, _loosen_same_suite),
    "cnsa2_with_hkdf_sha256": (
        lambda p, i: _build(p, _c2(i)["recipient"], "HKDF-SHA256", _c2(i)["signer"], _c2(i)["cert"], "sha512"),
        "cnsa2", None, _loosen_field("cnsa2", kdf_oid=table.HKDF_SHA256)),
    "v1_with_hkdf_sha384": (
        lambda p, i: _build(p, _v1(i)["recipient"], "HKDF-SHA384", _v1(i)["signer"], _v1(i)["cert"]),
        "v1", None, _loosen_field("v1", kdf_oid=table.HKDF_SHA384)),
    "cnsa2_with_shake256_digest": (
        lambda p, i: _build(p, _c2(i)["recipient"], "HKDF-SHA384", _c2(i)["signer"], _c2(i)["cert"]),
        "cnsa2", None, _loosen_field("cnsa2", digest_oid=None)),
}


def _peers(ids, spec):
    kem, sig = spec if isinstance(spec, tuple) else (spec, spec)
    kem_side = ids[PRIMARY.name if kem == "v1" else CNSA2.name]
    sig_side = ids[PRIMARY.name if sig == "v1" else CNSA2.name]
    return kem_side["recipient"], sig_side["cert"], kem_side["key"]


@pytest.mark.parametrize("control", sorted(CONTROLS))
def test_refusal_control(provider, ids, tmp_path, control):
    factory, spec, min_suite, _ = CONTROLS[control]
    wire = factory(provider, ids)
    recipient, cert, key = _peers(ids, spec)
    with pytest.raises(ProfileMismatch):
        _open(provider, tmp_path, wire, recipient, cert, key, min_suite)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("control", sorted(CONTROLS))
def test_control_passes_loosened_checker(provider, ids, tmp_path, monkeypatch, control):
    """Climb rule: the control counts only if a checker relaxed on that one point lets it through."""
    factory, spec, min_suite, loosen = CONTROLS[control]
    wire = factory(provider, ids)
    recipient, cert, key = _peers(ids, spec)
    if loosen is None:
        min_suite = None  # The loosened form of the downgrade check is "no minimum".
    else:
        loosen(monkeypatch)
    assert _open(provider, tmp_path, wire, recipient, cert, key, min_suite).read_bytes() == PAYLOAD


@pytest.mark.parametrize("suite,peer_name,message", [
    ("cnsa2", "v1", "Recipient certificate is ML-KEM-768 but suite cnsa2 requires ML-KEM-1024"),
    ("v1", "cnsa2", "Recipient certificate is ML-KEM-1024 but suite v1 requires ML-KEM-768"),
])
def test_seal_refuses_wrong_level_keys(provider, ids, tmp_path, suite, peer_name, message):
    peer = ids[PRIMARY.name if peer_name == "v1" else CNSA2.name]
    clear, wire = tmp_path / "clear", tmp_path / "wire"
    clear.write_bytes(PAYLOAD)
    with pytest.raises(ProfileMismatch, match=message):
        deliver_file(provider, "seal", clear, wire, peer["recipient"], peer["cert"], peer["signer"], suite=suite)
    assert not wire.exists()


def test_seal_refuses_mixed_sender_key(provider, ids, tmp_path):
    clear, wire = tmp_path / "clear", tmp_path / "wire"
    clear.write_bytes(PAYLOAD)
    with pytest.raises(ProfileMismatch, match="Sender certificate is ML-DSA-65 but suite cnsa2 requires ML-DSA-87"):
        deliver_file(provider, "seal", clear, wire, _c2(ids)["recipient"], _v1(ids)["cert"], _v1(ids)["signer"],
                     suite="cnsa2")
    assert not wire.exists()


def test_seal_key_check_is_load_bearing(provider, ids, tmp_path, monkeypatch):
    """Loosened: without the key check the refusal no longer names both key types."""
    monkeypatch.setattr(delivery, "_check_keys", lambda *a: None)
    clear, wire = tmp_path / "clear", tmp_path / "wire"
    clear.write_bytes(PAYLOAD)
    with pytest.raises(Exception) as caught:
        deliver_file(provider, "seal", clear, wire, _v1(ids)["recipient"], _v1(ids)["cert"], _v1(ids)["signer"],
                     suite="cnsa2")
    assert "requires ML-KEM-1024" not in str(caught.value)


def test_unknown_suite_names_refused():
    with pytest.raises(ValueError, match="Unknown suite"):
        table.profile("cnsa3")
