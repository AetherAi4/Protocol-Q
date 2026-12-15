"""The hash-based suite (slh192) and the pre-shared key layer.

slh192 is checked on the OpenSSL engine, which is the only engine that has SLH-DSA today; the
native engine has to refuse it by name. The key layer sits above the engines, so it is checked
on both, in every suite each engine can run."""
import itertools
import json
import subprocess
import sys

import pytest

from protocol_q import identity
from protocol_q.backend import AUTH_ENVELOPED, OpenSSLBackend
from protocol_q.delivery import ProfileMismatch, deliver_file, identify
from protocol_q.identity import IdentityError, keygen
from protocol_q.native import NativeBackend
from protocol_q.provider import profile as suite_entry
from protocol_q.psk import OVERHEAD, PskError

from native_helpers import Party

PAYLOAD = b"\x00hash-based signature and key layer control\xff\n"
LAYOUTS = ("v1", "v2")
KEY, OTHER_KEY = bytes(range(32)), bytes(range(1, 33))
# (engine that seals, engine that opens, suite) for every pair both engines can run.
PSK_CELLS = (
             [(a, b, s) for s in ("v1", "cnsa2") for a in ("openssl", "native")
              for b in ("openssl", "native")] + [("openssl", "openssl", "slh192")])


@pytest.fixture(scope="module")
def engines(provider):
    return {"openssl": OpenSSLBackend(provider), "native": NativeBackend()}


@pytest.fixture(scope="module")
def parties(provider, tmp_path_factory):
    out = {}
    for suite in ("v1", "cnsa2", "slh192"):
        root = tmp_path_factory.mktemp(f"people-{suite}")
        out[suite] = {name: Party(root / name, name, "openssl", provider, suite)
                      for name in ("alice", "bob", "mallory")}
    return out


def _seal(engine, folder, who, layout, suite, psk=None, payload=PAYLOAD):
    clear, wire = folder / "clear", folder / "wire"
    clear.write_bytes(payload)
    a, b = who["alice"], who["bob"]
    deliver_file(engine, "seal", clear, wire, b.enc_cert, a.sign_cert, a.sign_key,
                 sender_sha256=a.sign_pin, recipient_sha256=b.enc_pin, profile=layout, suite=suite,
                 psk=psk)
    return wire


def _open(engine, folder, wire, who, layout, sender=None, psk=None, min_suite=None):
    sender = sender or who["alice"]
    b = who["bob"]
    out = folder / "out"
    deliver_file(engine, "open", wire, out, b.enc_cert, sender.sign_cert, b.dec_key,
                 sender_sha256=sender.sign_pin, recipient_sha256=b.enc_pin, profile=layout,
                 psk=psk, min_suite=min_suite)
    return out


# ------------------------------------------------------------------ slh192

@pytest.mark.parametrize("layout", LAYOUTS)
def test_slh192_recovers_the_exact_file_in_both_layouts(engines, parties, tmp_path, layout):
    who = parties["slh192"]
    wire = _seal(engines["openssl"], tmp_path, who, layout, "slh192")
    assert identify(wire.read_bytes(), v2=layout == "v2") == "slh192"
    assert _open(engines["openssl"], tmp_path, wire, who, layout).read_bytes() == PAYLOAD


@pytest.mark.parametrize("layout", LAYOUTS)
def test_native_engine_refuses_slh192_by_name(engines, parties, tmp_path, layout):
    who = parties["slh192"]
    with pytest.raises(ProfileMismatch, match="slh192 needs --backend openssl"):
        _seal(engines["native"], tmp_path, who, layout, "slh192")
    wire = _seal(engines["openssl"], tmp_path, who, layout, "slh192")
    with pytest.raises(ProfileMismatch, match="slh192 needs --backend openssl"):
        _open(engines["native"], tmp_path, wire, who, layout)
    assert not (tmp_path / "out").exists()
    with pytest.raises(IdentityError, match="need --backend openssl"):
        keygen("carol", tmp_path, "slh192", "native")
    assert not list(tmp_path.glob("carol.*"))


def test_slh192_refuses_a_signature_made_with_the_wrong_digest(engines, parties, provider, tmp_path):
    """OpenSSL signs SLH-DSA-SHA2-192s attributes with SHA-256 if asked. The suite does not."""
    who = parties["slh192"]
    a, b = who["alice"], who["bob"]
    entry = suite_entry("slh192")
    inner = engines["openssl"].encrypt_cms(PAYLOAD, b.enc_cert, entry)
    weak = provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap", "-outform",
                         "DER", "-signer", a.sign_cert, "-inkey", a.sign_key, "-md", "sha256"], inner)
    engines["openssl"].verify_cms(weak, a.sign_cert)   # a real, valid signature
    wire = tmp_path / "wire"
    wire.write_bytes(weak)
    with pytest.raises(ProfileMismatch, match="slh192 signed-attribute digest"):
        _open(engines["openssl"], tmp_path, wire, who, "v1")
    assert not (tmp_path / "out").exists()


def test_a_shared_kem_does_not_blur_suites(engines, parties, tmp_path):
    """v1 and slh192 use the same recipient key type. The signature still names one suite."""
    v1, slh = parties["v1"], parties["slh192"]
    wire = _seal(engines["openssl"], tmp_path, v1, "v1", "v1")
    assert identify(wire.read_bytes()) == "v1"
    # An slh192 signature over a cnsa2 recipient is a mixed envelope.
    big = parties["cnsa2"]["bob"]
    inner = engines["openssl"].encrypt_cms(PAYLOAD, big.enc_cert, suite_entry("cnsa2"))
    mixed = engines["openssl"].sign_cms(inner, slh["alice"].sign_cert, slh["alice"].sign_key,
                                        suite_entry("slh192"))
    with pytest.raises(ProfileMismatch, match="Mixed suite: SLH-DSA-SHA2-192s signature over ML-KEM-1024"):
        identify(mixed)


def test_slh192_v2_refuses_a_re_signed_envelope(engines, parties, tmp_path):
    who = parties["slh192"]
    wire = _seal(engines["openssl"], tmp_path, who, "v2", "slh192")
    m = who["mallory"]
    inner = engines["openssl"].verify_cms(wire.read_bytes(), who["alice"].sign_cert)
    forged = tmp_path / "forged"
    forged.write_bytes(engines["openssl"].sign_cms(inner, m.sign_cert, m.sign_key,
                                                   suite_entry("slh192"), AUTH_ENVELOPED))
    with pytest.raises(ProfileMismatch, match="Protected sender fingerprint mismatch"):
        _open(engines["openssl"], tmp_path, forged, who, "v2", sender=m)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("layout", LAYOUTS)
def test_slh192_refuses_a_changed_byte(engines, parties, tmp_path, layout):
    who = parties["slh192"]
    wire = _seal(engines["openssl"], tmp_path, who, layout, "slh192")
    data = bytearray(wire.read_bytes())
    data[len(data) // 2] ^= 1
    wire.write_bytes(bytes(data))
    with pytest.raises((ProfileMismatch, RuntimeError, ValueError)):
        _open(engines["openssl"], tmp_path, wire, who, layout)
    assert not (tmp_path / "out").exists()


def test_min_suite_cnsa2_refuses_slh192(engines, parties, tmp_path):
    who = parties["slh192"]
    wire = _seal(engines["openssl"], tmp_path, who, "v2", "slh192")
    with pytest.raises(ProfileMismatch, match="below the required minimum"):
        _open(engines["openssl"], tmp_path, wire, who, "v2", min_suite="cnsa2")


def test_slh192_identity_checks_need_openssl_and_catch_a_swapped_certificate(parties, provider, tmp_path):
    alice, mallory = parties["slh192"]["alice"], parties["slh192"]["mallory"]
    identity.use_provider(None)
    try:
        with pytest.raises(IdentityError, match="needs --openssl and --sha256"):
            identity.fingerprint(alice.pem)
        identity.use_provider(provider)
        assert identity.fingerprint(alice.pem) == alice.fingerprint
        # Alice's signing certificate followed by an encryption certificate Mallory issued.
        swapped = tmp_path / "swapped.pem"
        swapped.write_bytes(alice.sign_cert.read_bytes() + mallory.enc_cert.read_bytes())
        with pytest.raises(IdentityError, match="not issued by the signing key"):
            identity.fingerprint(swapped)
        # Same name on both certificates, so only the signature itself can tell them apart.
        twin = Party(tmp_path / "twin", "alice", "openssl", provider, "slh192")
        swapped.write_bytes(alice.sign_cert.read_bytes() + twin.enc_cert.read_bytes())
        with pytest.raises(IdentityError, match="not issued by the signing key"):
            identity.fingerprint(swapped)
    finally:
        identity.use_provider(provider)


# ------------------------------------------------------------------ pre-shared key layer

@pytest.mark.parametrize("sealer,opener,suite", PSK_CELLS)
def test_key_layer_recovers_the_exact_file(engines, parties, tmp_path, sealer, opener, suite):
    who = parties[suite]
    wire = _seal(engines[sealer], tmp_path, who, "v2", suite, psk=KEY)
    assert _open(engines[opener], tmp_path, wire, who, "v2", psk=KEY).read_bytes() == PAYLOAD


@pytest.mark.parametrize("opener,suite", [("openssl", "v1"), ("native", "v1"), ("openssl", "cnsa2"),
                                          ("native", "cnsa2"), ("openssl", "slh192")])
def test_key_layer_refusals(engines, parties, tmp_path, opener, suite):
    who = parties[suite]
    layered = _seal(engines["openssl"], tmp_path, who, "v2", suite, psk=KEY)
    with pytest.raises(PskError, match="does not open this envelope"):
        _open(engines[opener], tmp_path, layered, who, "v2", psk=OTHER_KEY)
    with pytest.raises(ProfileMismatch, match="has a pre-shared key layer"):
        _open(engines[opener], tmp_path, layered, who, "v2")
    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()
    plain = _seal(engines["openssl"], plain_dir, who, "v2", suite)
    with pytest.raises(ProfileMismatch, match="has no pre-shared key layer"):
        _open(engines[opener], plain_dir, plain, who, "v2", psk=KEY)
    assert not (tmp_path / "out").exists() and not (plain_dir / "out").exists()


def test_the_recipient_key_alone_does_not_reveal_the_file(engines, parties, tmp_path):
    """Open both CMS layers by hand, as someone holding Bob's ML-KEM key would. No file inside."""
    who = parties["v1"]
    marker = b"FIND-ME-" * 64
    wire = _seal(engines["openssl"], tmp_path, who, "v2", "v1", psk=KEY, payload=marker)
    from pyasn1.codec.der import encoder
    from pyasn1_alt_modules import rfc5083, rfc5652
    content = engines["openssl"].verify_cms(wire.read_bytes(), who["alice"].sign_cert)
    info = rfc5652.ContentInfo()
    info["contentType"] = rfc5083.id_ct_authEnvelopedData
    info["content"] = content
    frame = engines["openssl"].decrypt_cms(encoder.encode(info), who["bob"].enc_cert, who["bob"].dec_key)
    assert b"FIND-ME-" not in frame and len(frame) == 80 + len(marker) + OVERHEAD
    plain = tmp_path / "p"
    plain.mkdir()
    bare = _seal(engines["openssl"], plain, who, "v2", "v1", payload=marker)
    assert len(wire.read_bytes()) - len(bare.read_bytes()) == OVERHEAD


def test_key_layer_is_bound_to_both_people(engines, parties, tmp_path):
    """The same key and layer bytes do not open under a different sender."""
    from protocol_q import psk
    a, b, m = (parties["v1"][n] for n in ("alice", "bob", "mallory"))
    pins = [bytes.fromhex(x) for x in (a.sign_pin, b.enc_pin, m.sign_pin)]
    layer = psk.wrap(KEY, PAYLOAD, pins[0], pins[1])
    assert psk.unwrap(KEY, layer, pins[0], pins[1]) == PAYLOAD
    with pytest.raises(PskError):
        psk.unwrap(KEY, layer, pins[2], pins[1])


def test_key_layer_needs_the_v2_layout_and_a_real_key(engines, parties, tmp_path):
    from protocol_q import psk
    with pytest.raises(ValueError, match="needs the v2 layout"):
        _seal(engines["openssl"], tmp_path, parties["v1"], "v1", "v1", psk=KEY)
    assert not (tmp_path / "wire").exists()
    for size in (0, 31, 1025):
        short = tmp_path / f"k{size}"
        short.write_bytes(b"k" * size)
        with pytest.raises(PskError, match="32 to 1024 bytes"):
            psk.load(short)


def test_command_line_end_to_end_with_slh192_and_a_key_file(provider, tmp_path):
    env = {"PROTOCOL_Q_HOME": str(tmp_path / "home"), "PATH": "/usr/bin:/bin",
           **{k: v for k, v in __import__("os").environ.items()
              if k.upper() in ("LD_LIBRARY_PATH", "PYTHONPATH", "SYSTEMROOT")}}
    tool = ["--backend", "openssl", "--openssl", str(provider.path), "--sha256", provider.sha256]

    def run(*args, ok=True):
        proc = subprocess.run([sys.executable, "-m", "protocol_q", *map(str, args)], env=env,
                              cwd=tmp_path, capture_output=True, text=True, timeout=120)
        assert (proc.returncode == 0) is ok, proc.stderr
        return json.loads(proc.stdout) if ok else proc.stderr

    prints = {n: run("keygen", *tool, "--suite", "slh192", "--name", n)["fingerprint"]
              for n in ("alice", "bob")}
    (tmp_path / "shared.key").write_bytes(KEY)
    (tmp_path / "note.txt").write_bytes(PAYLOAD)
    sealed = run("seal", *tool, "--to", "bob.pem", "--expect", prints["bob"], "--key", "alice.key",
                 "--profile", "v2", "--suite", "slh192", "--psk-file", "shared.key", "note.txt", "note.pq")
    assert (sealed["suite"], sealed["psk_layer"]) == ("slh192", True)
    assert "pre-shared key layer" in run("open", *tool, "--from", "alice.pem", "--expect", prints["alice"],
                                         "--key", "bob.key", "--profile", "v2", "note.pq", "no.txt", ok=False)
    assert not (tmp_path / "no.txt").exists()
    opened = run("open", *tool, "--from", "alice", "--key", "bob.key", "--profile", "v2",
                 "--psk-file", "shared.key", "note.pq", "back.txt")
    assert opened["suite"] == "slh192" and (tmp_path / "back.txt").read_bytes() == PAYLOAD
    assert "needs --openssl and --sha256" in run("fingerprint", "alice.pem", ok=False)
    assert run("fingerprint", "alice.pem", "--openssl", provider.path, "--sha256",
               provider.sha256)["fingerprint"] == prints["alice"]
    assert "--profile v2" in run("seal", *tool, "--to", "bob", "--key", "alice.key",
                                 "--psk-file", "shared.key", "note.txt", "x.pq", ok=False)
