"""Wire layout (v1, v2) and algorithm suite (v1, cnsa2) are independent, and every
combination holds the same refusals. Runs against the real provider."""
import hashlib
import ssl

import pytest

from protocol_q.comparison import CNSA2, PRIMARY, _identities
from protocol_q.delivery import ProfileMismatch, deliver_file, identify
from protocol_q.provider import profile as suite_entry

PAYLOAD = b"\x00Protocol-Q layout and suite control\xff\n"
LAYOUTS = ("v1", "v2")
SUITES = {"v1": PRIMARY, "cnsa2": CNSA2}


def _pin(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text().strip())).hexdigest()


@pytest.fixture(scope="module")
def people(provider, tmp_path_factory):
    """Per suite: Alice (sender), Bob (recipient) and Mallory, a second enrolled sender."""
    out = {}
    for name, suite in SUITES.items():
        a = tmp_path_factory.mktemp(f"{name}-alice")
        m = tmp_path_factory.mktemp(f"{name}-mallory")
        signer, cert, key, recipient = _identities(provider, suite, a)
        m_signer, m_cert, _, _ = _identities(provider, suite, m)
        out[name] = dict(signer=signer, cert=cert, key=key, recipient=recipient,
                         m_signer=m_signer, m_cert=m_cert)
    return out


def _seal(provider, tmp_path, who, layout, suite):
    clear, wire = tmp_path / "clear", tmp_path / "wire"
    clear.write_bytes(PAYLOAD)
    deliver_file(provider, "seal", clear, wire, who["recipient"], who["cert"], who["signer"],
                 sender_sha256=_pin(who["cert"]), recipient_sha256=_pin(who["recipient"]),
                 profile=layout, suite=suite)
    return wire


def _open(provider, tmp_path, wire, who, layout, *, sender_cert=None, min_suite=None, name="out"):
    sender_cert = sender_cert or who["cert"]
    out = tmp_path / name
    deliver_file(provider, "open", wire, out, who["recipient"], sender_cert, who["key"],
                 sender_sha256=_pin(sender_cert), recipient_sha256=_pin(who["recipient"]),
                 profile=layout, min_suite=min_suite)
    return out


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("suite", SUITES)
def test_every_layout_and_suite_round_trips(provider, people, tmp_path, layout, suite):
    who = people[suite]
    wire = _seal(provider, tmp_path, who, layout, suite)
    assert identify(wire.read_bytes(), v2=layout == "v2") == suite
    assert _open(provider, tmp_path, wire, who, layout, min_suite=suite).read_bytes() == PAYLOAD


@pytest.mark.parametrize("suite", SUITES)
def test_a_layout_is_never_read_as_the_other(provider, people, tmp_path, suite):
    who = people[suite]
    for sealed, opened in (("v1", "v2"), ("v2", "v1")):
        folder = tmp_path / sealed
        folder.mkdir()
        wire = _seal(provider, folder, who, sealed, suite)
        with pytest.raises(ProfileMismatch):
            _open(provider, folder, wire, who, opened)
        assert not (folder / "out").exists()


@pytest.mark.parametrize("layout", LAYOUTS)
def test_minimum_suite_refuses_a_lower_envelope_in_both_layouts(provider, people, tmp_path, layout):
    who = people["v1"]
    wire = _seal(provider, tmp_path, who, layout, "v1")
    with pytest.raises(ProfileMismatch, match="below the required minimum"):
        _open(provider, tmp_path, wire, who, layout, min_suite="cnsa2")
    assert not (tmp_path / "out").exists()


def _resign_as(provider, wire, who, layout, suite):
    """Strip the outer signature with no key, then sign the same ciphertext as Mallory."""
    inner = provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                          "-certfile", who["cert"], "-noverify"], wire.read_bytes())
    extra = ["-econtent_type", "1.2.840.113549.1.9.16.1.23"] if layout == "v2" else []
    return provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap",
                         "-outform", "DER", "-signer", who["m_cert"], "-inkey", who["m_signer"],
                         *extra, *suite_entry(suite).signing_options], inner)


@pytest.mark.parametrize("suite", SUITES)
def test_layout_v2_refuses_a_re_signed_envelope_and_v1_does_not(provider, people, tmp_path, suite):
    """The documented difference between the layouts, shown with real post-quantum keys."""
    who = people[suite]
    for layout in LAYOUTS:
        folder = tmp_path / layout
        folder.mkdir()
        wire = _seal(provider, folder, who, layout, suite)
        forged = folder / "forged"
        forged.write_bytes(_resign_as(provider, wire, who, layout, suite))
        if layout == "v1":
            # Known limit of the v1 layout: the envelope opens under Mallory's pin.
            out = _open(provider, folder, forged, who, layout, sender_cert=who["m_cert"])
            assert out.read_bytes() == PAYLOAD
        else:
            with pytest.raises(ProfileMismatch, match="Protected sender fingerprint mismatch"):
                _open(provider, folder, forged, who, layout, sender_cert=who["m_cert"])
            assert not (folder / "out").exists()
