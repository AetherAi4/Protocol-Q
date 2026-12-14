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
