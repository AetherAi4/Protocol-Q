"""Q04. Only temporary identities and locally provisioned history pins."""
from dataclasses import replace
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key
import pytest

from native_helpers import Party
from protocol_q.history import SignerHistory
from protocol_q.sdk import Peer, StorageRefused
from protocol_q.signatures import SignaturePolicy, SignatureRefused, manifest_bytes


def create(folder, suite="v1"):
    party = Party(folder, folder.name, suite=suite)
    rule = SignaturePolicy(Peer(party.sign_cert, party.sign_pin.upper()), "build.release", suite)
    return rule, party.sign_key


@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
def test_rotation_restart_and_revocation(tmp_path, suite):
    first, key = create(tmp_path / "first", suite)
    other, replacement = create(tmp_path / "next", suite)
    initial = SignerHistory.start(first)
    message = b"release"
    wire = initial.current(first).sign_bytes(message, key)
    assert initial.current(first).verify_bytes(message, wire).suite == suite
    with pytest.raises(SignatureRefused):
        initial.historical_bytes(first, message, wire)
    seen = initial.observe_bytes(first, message, wire)
    with pytest.raises(SignatureRefused):
        seen.observe_bytes(first, message, wire)
    rotated = seen.rotate(other)
    assert rotated.historical_bytes(first, message, wire).signer_status == "retired"
    with pytest.raises(SignatureRefused):
        rotated.current(first)
    history = rotated.revoke(first.signer.sha256)
    target = tmp_path / "checkpoint"
    history.save(target)
    with pytest.raises(StorageRefused):
        initial.save(target)
    assert target.read_bytes() == history.snapshot()
    restored = SignerHistory.load(target, history.sha256.upper(), previous=seen)
    assert restored == history
    proof = restored.historical_bytes(first, message, wire)
    assert (proof.signer_status, proof.observed_at_event) == ("revoked", 2)
    assert proof.history_sha256 == history.sha256
    assert proof.receipt.receipt_sha256 == hashlib.sha256(wire).hexdigest()
    for bad_data, bad_wire in [(message+b"!", wire), (message, wire[:-1]),
                               (message, first.sign_bytes(message, key))]:
        with pytest.raises(SignatureRefused):
            restored.historical_bytes(first, bad_data, bad_wire)
    with pytest.raises(SignatureRefused):
        restored.observe_bytes(first, message, wire)
    new = restored.current(other).sign_bytes(message, replacement)
    assert restored.observe_bytes(other, message, new).historical_bytes(
        other, message, new).observed_at_event == 5
    with pytest.raises(SignatureRefused):
        restored.current(other).verify_bytes(message, wire)


def test_revoke_first_no_fallback_and_no_output(tmp_path):
    old, key = create(tmp_path / "old")
    new, _ = create(tmp_path / "new")
    third, _ = create(tmp_path / "third")
    source, receipt = tmp_path / "file", tmp_path / "sig"
    source.write_bytes(b"input")
    history = SignerHistory.start(old)
    history.current(old).sign_file(source, receipt, key)
    history = history.observe_file(old, source, receipt).rotate(new).revoke(new.signer.sha256)
    blocked = tmp_path / "blocked"
    for policy in (old, new, third):
        with pytest.raises(SignatureRefused, match="not active"):
            history.current(policy).sign_file(source, blocked, key)
        with pytest.raises(SignatureRefused):
            history.observe_file(policy, source, receipt)
        assert not blocked.exists()
    assert history.historical_file(old, source, receipt).signer_status == "retired"
    source.write_bytes(b"changed")
    with pytest.raises(SignatureRefused):
        history.historical_file(old, source, receipt)
    for pin in (new.signer.sha256, third.signer.sha256, None, "xy"):
        with pytest.raises(SignatureRefused):
            history.revoke(pin)
    assert history.rotate(third).current(third) == third


def test_manifest_reverified_after_revoke(tmp_path):
    rule, key = create(tmp_path / "issuer")
    items = {"one": b"a", "two": b"b"}
    data = manifest_bytes(items)
    history = SignerHistory.start(rule)
    wire = history.current(rule).sign_manifest(data, items, key)
    revoked = history.observe_manifest(rule, data, items, wire).revoke(rule.signer.sha256)
    assert revoked.historical_manifest(rule, data, items, wire).signer_status == "revoked"
    for wrong in ({"one": b"a"}, {**items, "two": b"z"}):
        with pytest.raises(SignatureRefused):
            revoked.historical_manifest(rule, data, wrong, wire)
        with pytest.raises(SignatureRefused):
            history.observe_manifest(rule, data, wrong, wire)
    with pytest.raises(SignatureRefused):
        revoked.historical_bytes(rule, data, wire)
    with pytest.raises(SignatureRefused):
        revoked.current(rule)


def test_policy_pins_and_reissued_key(tmp_path):
    policy, key = create(tmp_path / "alice")
    history = SignerHistory.start(policy).revoke(policy.signer.sha256)
    cert = x509.load_pem_x509_certificate(policy.signer.certificate.read_bytes())
    reissued = (x509.CertificateBuilder().issuer_name(cert.issuer).subject_name(cert.subject)
                .serial_number(42).public_key(cert.public_key())
                .not_valid_before(cert.not_valid_before_utc).not_valid_after(cert.not_valid_after_utc)
                .sign(load_pem_private_key(key.read_bytes(), None), None))
    leaf = tmp_path / "replacement"
    leaf.write_bytes(reissued.public_bytes(Encoding.PEM))
    renewed = replace(policy, signer=Peer(leaf, hashlib.sha256(
        reissued.public_bytes(Encoding.DER)).hexdigest()))
    assert SignerHistory.start(renewed).current(renewed) == renewed
    for bad in (renewed, policy, replace(policy, purpose="other"), replace(policy, suite="cnsa2"),
                replace(policy, signer=Peer(leaf, "0"*64))):
        with pytest.raises(SignatureRefused):
            history.rotate(bad)
    with pytest.raises(SignatureRefused):
        SignerHistory.start(replace(policy, suite="cnsa2"))
    with pytest.raises(StorageRefused):
        SignerHistory.start(replace(policy, signer=Peer(tmp_path / "missing", "0"*64)))


def test_refuse_truncation_fork_and_wrong_scope(tmp_path):
    policy, key = create(tmp_path / "alice")
    old = SignerHistory.start(policy)
    seen = old.observe_bytes(policy, b"ok", policy.sign_bytes(b"ok", key))
    fork = old.revoke(policy.signer.sha256)
    for snapshot in (old, fork, SignerHistory.start(replace(policy, purpose="other"))):
        with pytest.raises(SignatureRefused):
            SignerHistory.load(snapshot.snapshot(), seen.sha256)
        with pytest.raises(SignatureRefused):
            SignerHistory.load(snapshot.snapshot(), snapshot.sha256, previous=seen)
    for wrong in (replace(policy, purpose="other"), replace(policy, suite="cnsa2")):
        with pytest.raises(SignatureRefused):
            old.current(wrong)
    for pin in (None, "1"*63, "x"*64):
        with pytest.raises(SignatureRefused):
            SignerHistory.load(old.snapshot(), pin)


def test_malformed_even_with_matching_digest(tmp_path):
    policy, key = create(tmp_path / "alice")
    wire = policy.sign_bytes(b"ok", key)
    data = SignerHistory.start(policy).observe_bytes(policy, b"ok", wire).snapshot()
    doc = json.loads(data)
    start, seen = doc["events"]
    revoke = ["revoke", start[1]]
    bad = [data+b" ", data.replace(b'{"events":', b'{"events":[],"events":'),
           data.replace(b"/v1", b"/v0"), b"["*2000, b"\xff", b"{}", b"x"*1048577]
    for events in ([], [seen], [start, start], [start, revoke, seen], [start, revoke, revoke],
                   [start, seen, seen], [start, ["observe", "0"*64, seen[2]]],
                   [start, ["extra", start[1]]], [start, ["revoke", False]], [None],
                   [start, ["revoke", start[1], start[2]]], [start]*4097):
        bad.append(json.dumps({**doc, "events": events}, sort_keys=True,
                              separators=(",", ":")).encode())
    for source in bad:
        with pytest.raises(SignatureRefused):
            SignerHistory.load(source, hashlib.sha256(source).hexdigest())


def test_reserve_space_for_revocations(tmp_path, monkeypatch):
    monkeypatch.setattr("protocol_q.history._LIMIT", 5)
    one, key = create(tmp_path / "one")
    two, _ = create(tmp_path / "two")
    history = SignerHistory.start(one)
    receipt = one.sign_bytes(b"content", key)
    full = history.observe_bytes(one, b"content", receipt).rotate(two)
    with pytest.raises(SignatureRefused, match="reserved"):
        full.rotate(create(tmp_path / "three")[0])
    closed = full.revoke(one.signer.sha256).revoke(two.signer.sha256)
    assert SignerHistory.load(closed.snapshot(), closed.sha256, previous=full) == closed
    assert closed.historical_bytes(one, b"content", receipt).signer_status == "revoked"


def test_short_event_sequences_against_set_model():
    """Exhaust two leaf pins, two keys, one receipt and up to five events."""
    from itertools import product

    def allowed(events):
        active = None
        enrolled, keys, revoked = set(), set(), set()
        observed = False
        for kind, pin, *extra in events:
            if kind == "activate":
                if pin in enrolled or extra[0] in keys:
                    return False
                active = pin
                enrolled.add(pin)
                keys.add(extra[0])
            elif kind == "revoke":
                if pin not in enrolled or pin in revoked:
                    return False
                if pin == active:
                    active = None
                revoked.add(pin)
            else:
                if observed or pin != active:
                    return False
                observed = True
        return True

    actions = []
    for pin in ("1"*64, "2"*64):
        actions.extend([("activate", pin, "a"*64), ("activate", pin, "b"*64),
                        ("observe", pin, "c"*64), ("revoke", pin)])
    accepted = 0
    for size in range(1, 6):
        for events in product(actions, repeat=size):
            if allowed(events):
                history = SignerHistory("test", "v1", events)
                assert SignerHistory.load(history.snapshot(), history.sha256) == history
                accepted += 1
            else:
                with pytest.raises(SignatureRefused):
                    SignerHistory("test", "v1", events)
    assert accepted == 108
