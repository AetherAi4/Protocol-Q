"""RFC 6238 Appendix B and disposable local operator state."""
from contextlib import closing
from dataclasses import replace
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from native_helpers import Party
from protocol_q import keys, operator_auth as auth
from protocol_q.sdk import Peer, StorageRefused
from protocol_q.signatures import SignaturePolicy

# RFC 6238 Appendix A reference seeds and Appendix B results, including leading zeros.
VECTORS = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]
SEED = (b"1234567890" * 4)[:32]


def clock(monkeypatch, seconds):
    monkeypatch.setattr(auth, "time", SimpleNamespace(time_ns=lambda: seconds * 10**9))


def never():
    pytest.fail("protected action ran on refusal")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    store = auth.ReplayStore.create(tmp_path / "operators #1?.db" if os.name != "nt"
                                    else tmp_path / "operators #1.db")
    operator = auth.Operator("alice", lambda: SEED)
    clock(monkeypatch, 59)
    store.enroll(operator, "46119246")
    return store, operator


@pytest.mark.parametrize("algorithm,column,length", [("sha1", 1, 20), ("sha256", 2, 32), ("sha512", 3, 64)])
@pytest.mark.parametrize("row", VECTORS)
def test_rfc6238(tmp_path, monkeypatch, algorithm, column, length, row):
    seed = (b"1234567890"*7)[:length]
    assert len(auth.generate_seed(algorithm)) == length
    operator = auth.Operator("test", lambda: seed, algorithm)
    store = auth.ReplayStore.create(tmp_path / "db")
    clock(monkeypatch, row[0])
    store.enroll(operator, row[column])
    with pytest.raises(auth.OperatorRefused):
        store.run(operator, row[column], never)


def test_validation_and_no_default_creation(tmp_path):
    for name in ["", "Alice", "../bob", "a"*65, None]:
        with pytest.raises(auth.OperatorRefused):
            auth.Operator(name, lambda: SEED)
    for field in (dict(algorithm="md5"), dict(digits=True), dict(digits=7), dict(allow_previous=1)):
        with pytest.raises(auth.OperatorRefused):
            auth.Operator("alice", lambda: SEED, **field)
    with pytest.raises(auth.ReplayStateRefused):
        auth.ReplayStore.create(Path("relative"))
    store = auth.ReplayStore(tmp_path / "absent", "0"*64)
    with pytest.raises(auth.ReplayStateRefused):
        store.run(auth.Operator("alice", lambda: SEED), "46119246", never)
    assert not list(tmp_path.iterdir())


def test_policy_binding_and_clock_rollback(setup, monkeypatch):
    store, alice = setup
    clock(monkeypatch, 1111111109)
    with pytest.raises(auth.OperatorRefused):
        store.run(alice, "67062674", never)  # next step
    for different in (replace(alice, name="bob"), replace(alice, digits=6),
                      replace(alice, allow_previous=True), replace(alice, get_seed=lambda: bytes(32)),
                      replace(alice, get_seed=lambda: SEED[:-1]), replace(alice, algorithm="sha1")):
        with pytest.raises(auth.OperatorRefused):
            store.run(different, "68084774", never)
    assert store.run(alice, "68084774", lambda: 42) == 42
    clock(monkeypatch, 1111111110)
    with pytest.raises(auth.OperatorRefused):
        store.run(alice, "68084774", never)  # previous step disabled
    assert store.run(alice, "67062674", lambda: True)
    clock(monkeypatch, 1111111109)
    with pytest.raises(auth.OperatorRefused):
        store.run(alice, "68084774", never)
    clock(monkeypatch, -1)
    with pytest.raises(auth.ReplayStateRefused):
        store.run(alice, "67062674", never)


def test_six_digits_and_previous_step(tmp_path, monkeypatch):
    store = auth.ReplayStore.create(tmp_path / "db")
    op = auth.Operator("alice", lambda: SEED, digits=6, allow_previous=True)
    clock(monkeypatch, 59)
    store.enroll(op, "119246")
    clock(monkeypatch, 1111111110)
    assert store.run(op, "084774", lambda: "previous") == "previous"
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "084774", never)
    assert store.run(op, "062674", lambda: "current") == "current"
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "084774", never)
    clock(monkeypatch, 1111111140)
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "062674", never)


def test_throttle_survives_restart(setup, monkeypatch):
    store, op = setup
    clock(monkeypatch, 1111111109)
    for bad in [None, b"68084774", "68084774\n", "６８０８４７７４", "00000000"]:
        with pytest.raises(auth.OperatorRefused):
            store.run(op, bad, never)
    restarted = auth.ReplayStore(store.path, store.store_id)
    with pytest.raises(auth.OperatorRefused):
        restarted.run(replace(op, get_seed=never), "68084774", never)
    clock(monkeypatch, 1111111110)
    assert restarted.run(op, "67062674", lambda: True)


def test_ambiguous_match_fails_closed(setup, monkeypatch):
    store, op = setup
    clock(monkeypatch, 1111111109)
    monkeypatch.setattr(auth, "_code", lambda *args: "12345678")
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "12345678", never)


def test_revoke_and_new_enrollment(setup, monkeypatch):
    store, op = setup
    clock(monkeypatch, 1111111109)
    for candidate in (op, replace(op, name="another")):
        with pytest.raises(auth.OperatorRefused):
            store.enroll(candidate, "68084774")
    store.revoke("alice")
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "68084774", never)
    with pytest.raises(auth.OperatorRefused):
        store.enroll(replace(op, name="another"), "68084774")
    fresh = replace(op, algorithm="sha512", get_seed=lambda: (b"1234567890"*7)[:64])
    store.enroll(fresh, "25091201")
    clock(monkeypatch, 1111111111)
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "67062674", never)
    assert store.run(fresh, "99943326", lambda: True)


def test_store_pin_tampering_and_loss(setup, monkeypatch):
    store, op = setup
    clock(monkeypatch, 1111111109)
    if os.name != "nt":
        assert store.path.stat().st_mode & 0o777 == 0o600
    original = store.path.read_bytes()
    assert SEED not in original and b"46119246" not in original
    with pytest.raises(auth.ReplayStateRefused):
        auth.ReplayStore.create(store.path)
    assert original == store.path.read_bytes()
    with pytest.raises(auth.ReplayStateRefused):
        replace(store, store_id="0"*64).run(op, "68084774", never)
    with closing(sqlite3.connect(store.path)) as db:
        db.execute("UPDATE operators SET last=0")
        db.commit()
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "68084774", never)
    store.path.write_bytes(b"garbage")
    with pytest.raises(auth.ReplayStateRefused):
        store.run(op, "68084774", never)
    store.path.unlink()
    with pytest.raises(auth.ReplayStateRefused):
        store.run(op, "68084774", never)
    assert not store.path.exists()


def test_commit_failure_never_grants(setup, monkeypatch):
    store, op = setup
    clock(monkeypatch, 1111111109)

    class Denied(sqlite3.Connection):
        def commit(self):
            raise sqlite3.OperationalError("simulated I/O error")

    with monkeypatch.context() as patch:
        connections = iter([sqlite3.Connection, Denied])
        patch.setattr(auth, "_connect", lambda path: sqlite3.connect(path, factory=next(connections)))
        with pytest.raises(auth.ReplayStateRefused):
            store.run(op, "68084774", never)
    assert store.run(op, "68084774", lambda: True)


def test_file_signing_and_spent_on_error(setup, tmp_path, monkeypatch):
    store, op = setup
    party = Party(tmp_path / "issuer", "issuer")
    rule = SignaturePolicy(Peer(party.sign_cert, party.sign_pin), "release")
    data, out = tmp_path / "payload", tmp_path / "receipt"
    data.write_bytes(b"fixture")

    def sign():
        rule.sign_file(data, out, party.sign_key)

    with pytest.raises(auth.OperatorRefused):
        store.run(op, "46119246", sign)
    assert not out.exists()
    clock(monkeypatch, 1111111109)
    store.run(op, "68084774", sign)
    assert rule.verify_file(data, out).size == 7
    receipt = out.read_bytes()
    clock(monkeypatch, 1111111111)
    with pytest.raises(StorageRefused):
        store.run(op, "67062674", sign)
    assert out.read_bytes() == receipt
    out.unlink()
    with pytest.raises(auth.OperatorRefused):
        store.run(op, "67062674", sign)
    assert not out.exists()


def test_concurrent_processes_and_restart(setup, tmp_path):
    store, _ = setup
    # A replay would create another output, even if the original worker exits abruptly.
    program = """
import os, sys
from pathlib import Path
from protocol_q import operator_auth as auth
auth._step = lambda: 1111111109 // 30
store = auth.ReplayStore(Path(sys.argv[1]), sys.argv[2])
operator = auth.Operator("alice", lambda: (b"1234567890"*4)[:32])
def action():
    Path(sys.argv[3]).write_bytes(b"accepted")
    os._exit(0)
sys.stdout.buffer.write(b"ready\\n")
sys.stdout.buffer.flush()
if sys.stdin.buffer.read(1) != b"x":
    sys.exit(4)
try:
    store.run(operator, "68084774", action)
except auth.ReplayStateRefused:
    sys.exit(3)
except auth.OperatorRefused:
    sys.exit(2)
"""
    cmd = [sys.executable, "-c", program, str(store.path), store.store_id]
    workers = [subprocess.Popen([*cmd, str(tmp_path / f"grant-{i}")], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
               for i in range(8)]
    for worker in workers:
        assert worker.stdout.readline() == b"ready\n"
        worker.stdout.close()
    for worker in workers:
        worker.stdin.write(b"x")
        worker.stdin.close()
    assert sorted(worker.wait(timeout=30) for worker in workers) == [0] + [2]*7
    assert subprocess.run([*cmd, str(tmp_path / "grant-restart")], input=b"x", timeout=30).returncode == 2
    assert len(list(tmp_path.glob("grant-*"))) == 1


def test_password_protected_factor(tmp_path, monkeypatch):
    password = b"disposable test password"
    path = tmp_path / "seed"
    pin = auth.store_password_seed(SEED, path, password)
    factor = auth.PasswordSeed(path, pin, lambda: password)
    assert SEED not in path.read_bytes() and "disposable" not in repr(factor)
    with pytest.raises(keys.KeyRefused):
        keys.PasswordPSK(path, pin, never)._load()
    store = auth.ReplayStore.create(tmp_path / "state")
    op = auth.Operator("alice", factor)
    clock(monkeypatch, 59)
    store.enroll(op, "46119246")
    clock(monkeypatch, 1111111109)
    with pytest.raises(auth.OperatorRefused):
        store.run(replace(op, get_seed=replace(factor, get_password=lambda: b"incorrect")), "68084774", never)
    assert store.run(op, "68084774", lambda: True)


def test_recheck_after_credential_prompt(setup, monkeypatch):
    store, op = setup
    clock(monkeypatch, 1111111109)

    def revoke_during_prompt():
        store.revoke("alice")
        return SEED

    with pytest.raises(auth.OperatorRefused):
        store.run(replace(op, get_seed=revoke_during_prompt), "68084774", never)
    with pytest.raises(auth.OperatorRefused):
        store.run(replace(op, get_seed=never), "68084774", never)


def test_step_rollover_during_prompt(setup, monkeypatch):
    store, op = setup
    clock(monkeypatch, 1111111109)

    def wait():
        clock(monkeypatch, 1111111110)
        return SEED

    with pytest.raises(auth.OperatorRefused):
        store.run(replace(op, get_seed=wait), "68084774", never)
    assert store.run(op, "67062674", lambda: True)


def test_enrollment_failure_and_redaction(tmp_path, monkeypatch):
    store = auth.ReplayStore.create(tmp_path / "db")
    op = auth.Operator("alice", lambda: SEED)
    clock(monkeypatch, 59)
    with pytest.raises(auth.OperatorRefused):
        store.enroll(op, "00000000")
    with pytest.raises(auth.OperatorRefused):
        store.run(replace(op, get_seed=never), "46119246", never)
    store.enroll(op, "46119246")
    clock(monkeypatch, 1111111109)

    def unavailable():
        raise RuntimeError("hidden token diagnostic")

    with pytest.raises(auth.OperatorRefused) as err:
        store.run(replace(op, get_seed=unavailable), "68084774", never)
    assert err.value.__suppress_context__ and "hidden" not in str(err.value)
    assert store.run(op, "68084774", lambda: True)


def test_counter_past_32_bits(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.twofactor.hotp import HOTP

    reference = HOTP(SEED, 8, SHA256())
    store = auth.ReplayStore.create(tmp_path / "db")
    op = auth.Operator("alice", lambda: SEED)
    for step in [0, 2**32, 2**32 + 1]:
        clock(monkeypatch, step * 30)
        code = reference.generate(step).decode("ascii")
        if step == 0:
            store.enroll(op, code)
        else:
            assert store.run(op, code, lambda: True)
        with pytest.raises(auth.OperatorRefused):
            store.run(op, code, never)
