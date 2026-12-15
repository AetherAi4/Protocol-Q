"""Policy tests use a process-local lookup table. Only Windows tests exercise DPAPI."""
import hashlib
import os

import pytest

from protocol_q import custody, identity
from protocol_q.custody import CustodyRefused, Scope


@pytest.fixture
def simulated(monkeypatch):
    records = {}
    calls = []

    def substitute(data, entropy, scope, *, protect):
        calls.append((scope, protect))
        if protect:
            token = os.urandom(32)
            records[token, entropy, scope] = data
            return token
        try:
            return records[data, entropy, scope]
        except KeyError:
            raise CustodyRefused("wrong context") from None

    monkeypatch.setattr(custody, "_dpapi", substitute)
    return calls


def psk_file(root):
    path = root / "source"
    path.write_bytes(b"\x00" + os.urandom(32) + b"\n")
    return path


def check_psk(root, scope):
    source, record = psk_file(root), root / "record"
    original = source.read_bytes()
    pin = custody.migrate_psk(source, record, scope=scope)
    assert source.read_bytes() == original
    sealed = record.read_bytes()
    assert original not in sealed
    assert pin == hashlib.sha256(sealed).hexdigest()
    assert custody.recover_psk(record, pin, scope=scope) == original
    with pytest.raises(FileExistsError):
        custody.migrate_psk(source, record, scope=scope)
    assert record.read_bytes() == sealed
    other = Scope.CURRENT_USER if scope is Scope.LOCAL_MACHINE else Scope.LOCAL_MACHINE
    with pytest.raises(CustodyRefused):
        custody.recover_psk(record, pin, scope=other)
    record.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    with pytest.raises(CustodyRefused):
        custody.recover_psk(record, pin, scope=scope)


@pytest.mark.parametrize("scope", list(Scope))
def test_psk_policy(simulated, tmp_path, scope):
    check_psk(tmp_path, scope)


def test_default_and_purpose(simulated, tmp_path):
    source, record = psk_file(tmp_path), tmp_path / "record"
    with pytest.raises(CustodyRefused):
        custody.migrate_psk(source, record, scope="machine")
    assert not record.exists() and not simulated
    pin = custody.migrate_psk(source, record)
    assert simulated == [(Scope.CURRENT_USER, True), (Scope.CURRENT_USER, False)]
    with pytest.raises(CustodyRefused):
        custody.recover_identity(record, pin, tmp_path / "unused")
    with pytest.raises(CustodyRefused):
        custody.recover_psk(record, "0" * 64)
    assert len(simulated) == 2
    # Even a relabeled header with a recomputed digest has different DPAPI entropy.
    altered = record.read_bytes().replace(b"Upsk", b"Mpsk", 1)
    record.write_bytes(altered)
    with pytest.raises(CustodyRefused):
        custody.recover_psk(record, hashlib.sha256(altered).hexdigest(), scope=Scope.LOCAL_MACHINE)


def check_identity(root, suite):
    source, bundle, _ = identity.keygen("alice", root, suite)
    other, wrong, _ = identity.keygen("bob", root, suite)
    record = root / "store"
    original = source.read_bytes()
    with pytest.raises(CustodyRefused):
        custody.migrate_identity(source, wrong, record)
    assert not record.exists()
    pin = custody.migrate_identity(source, bundle, record)
    assert source.read_bytes() == original and original not in record.read_bytes()
    with pytest.raises(CustodyRefused):
        custody.recover_identity(record, pin, wrong)
    backup = root / "backup"
    record.rename(backup)
    assert custody.recover_identity(backup, pin, bundle) == original
    source.write_bytes(identity.PEM_KEY.findall(original)[0] + b"\n"
                       + identity.PEM_KEY.findall(other.read_bytes())[1])
    with pytest.raises(CustodyRefused):
        custody.migrate_identity(source, bundle, record)
    assert not record.exists()


@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
def test_identity_policy(simulated, tmp_path, suite):
    check_identity(tmp_path, suite)


def test_failed_readback(monkeypatch, tmp_path):
    monkeypatch.setattr(custody, "_dpapi", lambda *args, **kwargs: b"invalid")
    source = psk_file(tmp_path)
    with pytest.raises(CustodyRefused):
        custody.migrate_psk(source, tmp_path / "store")
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.skipif(os.name == "nt", reason="requires non-Windows")
def test_no_plaintext_fallback(tmp_path):
    source = psk_file(tmp_path)
    with pytest.raises(CustodyRefused, match="Windows DPAPI"):
        custody.migrate_psk(source, tmp_path / "store")
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.skipif(os.name != "nt", reason="requires Windows DPAPI")
@pytest.mark.parametrize("scope", list(Scope))
def test_windows_psk(tmp_path, scope):
    check_psk(tmp_path, scope)


@pytest.mark.skipif(os.name != "nt", reason="requires Windows DPAPI")
def test_windows_identity(tmp_path):
    check_identity(tmp_path, "v1")


def test_dpapi_call_contract(monkeypatch):
    """Inspect pointer marshaling and flags without invoking any Windows code."""
    import ctypes
    from types import SimpleNamespace

    flags_seen = []
    buffers = []
    cleared = []

    def transform(source, description, entropy, reserved, prompt, flags, result):
        def blob(ref):
            return ctypes.cast(ref, ctypes.POINTER(custody._Blob)).contents

        assert description is reserved is prompt is None
        assert ctypes.string_at(blob(entropy).data, blob(entropy).size) == b"context"
        data = ctypes.string_at(blob(source).data, blob(source).size)
        flags_seen.append(flags)
        buffer = ctypes.create_string_buffer(data[::-1])
        buffers.append(buffer)
        blob(result).size = len(data)
        blob(result).data = ctypes.addressof(buffer)
        return 1

    def free(address):
        cleared.append(ctypes.string_at(address, 4))

    dll = SimpleNamespace(CryptProtectData=transform, CryptUnprotectData=transform, LocalFree=free)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **kw: dll, raising=False)
    monkeypatch.setattr(custody, "os", SimpleNamespace(name="nt"))
    for scope in (Scope.CURRENT_USER, Scope.LOCAL_MACHINE):
        protected = custody._dpapi(b"a\x00bc", b"context", scope, protect=True)
        assert protected == b"cb\x00a"
        assert custody._dpapi(protected, b"context", scope, protect=False) == b"a\x00bc"
    assert flags_seen == [1, 1, 5, 1]
    assert cleared == [bytes(4)] * 4


def protected_pair(root, suite="v1", layout="v2", scope=Scope.CURRENT_USER):
    from protocol_q.sdk import Channel, Peer

    def party(name, role):
        folder = root / name
        folder.mkdir()
        source, bundle, _ = identity.keygen(name, folder, suite)
        leaf, pin = identity.single_cert(bundle, role, folder)
        record = folder / "identity.dpapi"
        digest = custody.migrate_identity(source, bundle, record, scope=scope)
        source.unlink()  # Disposable fixture. No plaintext key path remains for delivery.
        return Peer(leaf, pin), custody.ProtectedIdentity(record, digest, bundle, scope)

    sender, a = party("alice", "sign")
    recipient, b = party("bob", "decrypt")
    secret = psk_file(root)
    record = root / "psk.dpapi"
    digest = custody.migrate_psk(secret, record, scope=scope)
    secret.unlink()
    return Channel(sender, recipient, layout), a, b, custody.ProtectedPSK(record, digest, scope)


def check_protected_delivery(root, suite, layout, scope, monkeypatch):
    from protocol_q.native import NativeBackend

    channel, a, b, psk = protected_pair(root, suite, layout, scope)
    backend = NativeBackend()
    secret = psk if layout == "v2" else None
    payload = b"\x00\xffprotected delivery\n"
    source, wire, out = (root / name for name in ("clear", "wire", "out"))
    source.write_bytes(payload)
    assert not list(root.rglob("*.key"))
    monkeypatch.setattr(identity, "write_private", lambda *args: pytest.fail("private file export"))
    monkeypatch.setattr(identity, "operation_files", lambda *args: pytest.fail("split key export"))
    assert channel.seal_file(backend, source, wire, a, suite=suite, psk=secret) == suite
    assert channel.open_bytes(backend, wire.read_bytes(), b, min_suite=suite, psk=secret) == payload
    wire.write_bytes(channel.seal_bytes(backend, payload, a, suite=suite, psk=secret))
    assert channel.open_file(backend, wire, out, b, min_suite=suite, psk=secret) == suite
    assert out.read_bytes() == payload
    assert not list(root.rglob("*.key"))


@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
@pytest.mark.parametrize("layout", ["v1", "v2"])
@pytest.mark.parametrize("scope", list(Scope))
def test_protected_delivery(simulated, tmp_path, suite, layout, scope, monkeypatch):
    check_protected_delivery(tmp_path, suite, layout, scope, monkeypatch)
    # Three migrations each perform one readback. Each operation recovers its own keys.
    assert simulated.count((scope, False)) == 3 + (8 if layout == "v2" else 4)


@pytest.mark.skipif(os.name != "nt", reason="requires Windows DPAPI")
@pytest.mark.parametrize("scope", list(Scope))
def test_windows_protected_delivery(tmp_path, scope, monkeypatch):
    check_protected_delivery(tmp_path, "v1", "v2", scope, monkeypatch)


def test_custody_refusals_before_publication(simulated, tmp_path):
    from dataclasses import replace
    from native_helpers import damaged
    from protocol_q.native import NativeBackend
    from protocol_q.sdk import InputRefused, StorageRefused

    channel, a, b, secret = protected_pair(tmp_path)
    engine = NativeBackend()
    source, output = tmp_path / "wire", tmp_path / "out"
    wire = channel.seal_bytes(engine, b"payload", a, psk=secret)
    source.write_bytes(wire)
    simulated.clear()
    wrong_peer = replace(channel, recipient=replace(channel.recipient, sha256="0" * 64))
    with pytest.raises(InputRefused):
        wrong_peer.open_file(engine, source, output, b, psk=secret)
    with pytest.raises(InputRefused):
        channel.open_bytes(engine, damaged(wire), b, psk=secret)
    with pytest.raises(InputRefused):
        channel.open_bytes(engine, wire, b, psk=secret, min_suite="cnsa2")
    with pytest.raises(InputRefused):
        channel.seal_file(type("Fake", (), {"name": "native"})(), source, output, a, psk=secret)
    assert not simulated and not output.exists()

    for key, psk in [(a, secret), (replace(b, pin="0" * 64), secret),
                     (replace(b, bundle=a.bundle), secret), (b, replace(secret, pin="0" * 64)),
                     (b, replace(secret, scope=Scope.LOCAL_MACHINE)), (b, None)]:
        with pytest.raises(InputRefused):
            channel.open_file(engine, source, output, key, psk=psk)
        assert not output.exists()
    with pytest.raises(InputRefused):
        channel.seal_file(engine, source, output, b)
    assert not output.exists()
    assert channel.open_bytes(engine, wire, b, psk=secret) == b"payload"
    b.record.write_bytes(damaged(b.record.read_bytes()))
    with pytest.raises(InputRefused):
        channel.open_file(engine, source, output, b, psk=secret)
    assert not output.exists()
    b.record.unlink()
    with pytest.raises(StorageRefused):
        channel.open_file(engine, source, output, b, psk=secret)
    assert not output.exists()


def test_protected_delivery_openssl_interop(simulated, tmp_path, provider):
    from native_helpers import Party
    from protocol_q.native import NativeBackend
    from protocol_q.sdk import Channel, InputRefused, Peer

    a = Party(tmp_path / "sender", "alice")
    b = Party(tmp_path / "recipient", "bob")
    channel = Channel(Peer(a.sign_cert, a.sign_pin), Peer(b.enc_cert, b.enc_pin), "v2")

    def protect(party):
        record = party.key.with_suffix(".dpapi")
        pin = custody.migrate_identity(party.key, party.pem, record)
        return custody.ProtectedIdentity(record, pin, party.pem)

    sender, recipient = protect(a), protect(b)
    secret = psk_file(tmp_path)
    record = tmp_path / "secret.dpapi"
    psk = custody.ProtectedPSK(record, custody.migrate_psk(secret, record))
    payload = b"cross-backend"
    wire = channel.seal_bytes(NativeBackend(), payload, sender, psk=psk)
    assert channel.open_bytes(provider, wire, b.dec_key, psk=secret.read_bytes()) == payload
    wire = channel.seal_bytes(provider, payload, a.sign_key, psk=secret.read_bytes())
    assert channel.open_bytes(NativeBackend(), wire, recipient, psk=psk) == payload
    with pytest.raises(InputRefused):
        channel.open_bytes(provider, wire, recipient, psk=psk)


def test_protected_identity_requires_exact_leaf(simulated, tmp_path):
    from dataclasses import replace
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key
    from protocol_q.native import NativeBackend
    from protocol_q.sdk import InputRefused, Peer

    channel, a, _, _ = protected_pair(tmp_path)
    original = x509.load_pem_x509_certificate(channel.sender.certificate.read_bytes())
    bundle = custody.recover_identity(a.record, a.pin, a.bundle)
    key = load_pem_private_key(identity.PEM_KEY.findall(bundle)[0], password=None)
    replacement = (x509.CertificateBuilder().issuer_name(original.issuer)
                   .subject_name(original.subject).serial_number(original.serial_number + 10)
                   .public_key(original.public_key()).not_valid_before(original.not_valid_before_utc)
                   .not_valid_after(original.not_valid_after_utc).sign(key, None))
    leaf = tmp_path / "reissued.pem"
    leaf.write_bytes(replacement.public_bytes(Encoding.PEM))
    new_pin = hashlib.sha256(replacement.public_bytes(Encoding.DER)).hexdigest()
    reissued = replace(channel, sender=Peer(leaf, new_pin))
    with pytest.raises(InputRefused):
        reissued.seal_bytes(NativeBackend(), b"fixture", a)


def test_no_unpinned_protected_entry_point(simulated, tmp_path):
    from protocol_q.delivery import ProfileMismatch, deliver_file, open_envelope, seal
    from protocol_q.native import NativeBackend

    channel, a, b, _ = protected_pair(tmp_path, layout="v1")
    engine = NativeBackend()
    source, output = tmp_path / "source", tmp_path / "out"
    source.write_bytes(b"payload")
    wire = channel.seal_bytes(engine, source.read_bytes(), a)
    simulated.clear()
    leaves = channel.recipient.certificate, channel.sender.certificate
    with pytest.raises(ProfileMismatch):
        seal(engine, source.read_bytes(), *leaves, a)
    with pytest.raises(ProfileMismatch):
        open_envelope(engine, wire, *leaves, b)
    with pytest.raises(ProfileMismatch):
        deliver_file(engine, "seal", source, output, *leaves, a)
    assert not simulated and not output.exists()


def test_two_account_rehearsal_policy(simulated, monkeypatch):
    from tools import check_windows_custody as rehearsal

    data = rehearsal.prepare("first")
    pin = hashlib.sha256(data).hexdigest()
    assert list(rehearsal.check(data, pin, "first", other=False).values()) == ["recovered"] * 4
    with pytest.raises(ValueError, match="Wrong account"):
        rehearsal.check(data, pin, "first", other=True)
    with pytest.raises(ValueError, match="digest mismatch"):
        rehearsal.check(data + b" ", pin, "second", other=True)
    with pytest.raises(ValueError, match="Unexpected recovery"):
        rehearsal.check(data, pin, "second", other=True)

    original = custody._dpapi

    def isolate(data, entropy, scope, *, protect):
        if scope is Scope.CURRENT_USER:
            raise custody.DPAPIRefused("simulated account boundary")
        return original(data, entropy, scope, protect=protect)

    monkeypatch.setattr(custody, "_dpapi", isolate)
    assert rehearsal.check(data, pin, "second", other=True) == {
        "CURRENT_USER.identity": "dpapi-refused", "CURRENT_USER.psk": "dpapi-refused",
        "LOCAL_MACHINE.identity": "recovered", "LOCAL_MACHINE.psk": "recovered",
    }

    def unavailable(*args, **kwargs):
        raise CustodyRefused("unavailable")

    monkeypatch.setattr(custody, "_dpapi", unavailable)
    with pytest.raises(CustodyRefused, match="unavailable"):
        rehearsal.check(data, pin, "second", other=True)


@pytest.mark.skipif(os.name != "nt", reason="requires Windows DPAPI")
def test_windows_rehearsal_restart(tmp_path):
    import json
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    fixture = tmp_path / "test.json"

    def run(phase, *args):
        cmd = [sys.executable, "-m", "tools.check_windows_custody", phase,
               str(fixture), "--allow-machine-fixtures", *args]
        return subprocess.run(cmd, cwd=root, timeout=60, capture_output=True, text=True)

    prepared = run("prepare")
    assert prepared.returncode == 0, prepared.stderr
    pin = json.loads(prepared.stdout)["sha256"]
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == pin
    owner = run("owner", "--sha256", pin)
    assert owner.returncode == 0, owner.stderr
    assert list(json.loads(owner.stdout)["results"].values()) == ["recovered"] * 4
    same = run("other", "--sha256", pin)
    assert same.returncode != 0 and not same.stdout and "Wrong account" in same.stderr
