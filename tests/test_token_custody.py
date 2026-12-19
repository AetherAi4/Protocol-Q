"""Opt-in Q09 tests. Only the two pinned Debian SoftHSM binaries can initialize fixtures."""
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

import pytest

from native_helpers import Party, damaged
from protocol_q import custody, identity, keys, legacy_inventory, token_custody as tc
from protocol_q.native import NativeBackend
from protocol_q.sdk import Channel, InputRefused, Peer, StorageRefused
from protocol_q.signatures import SignaturePolicy, SignatureRefused, manifest_bytes

LIB = "f2c19104e9b4b52681f224e07ff35b02982cde2ddac5c5afc851e37262f753fd"
UTIL = "fef5ae8856a28ea74ceeffb191b8d3016289ba1076623bc2e90cf4456d29d940"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def never():
    pytest.fail("unexpected token login")


def test_invalid_config_and_module_pin_before_login(tmp_path):
    fake = tmp_path / "missing"
    token = tc.TokenKey(fake, LIB, b"serial", b"x"*16, never)
    assert token.policy is tc.SlotPolicy.HARDWARE
    assert "get_pin" not in repr(token)
    for change in (dict(module=Path("relative")), dict(module_sha256="z"*64), dict(key_id=b""),
                   dict(serial=b" "), dict(policy="hardware"), dict(get_pin=None)):
        with pytest.raises(tc.TokenRefused):
            replace(token, **change)
    out = tmp_path / "none"
    with pytest.raises(tc.TokenRefused):
        tc.store_psk(bytes(32), out, token)
    fake.write_bytes(b"not a module")
    with pytest.raises(tc.TokenRefused):
        tc.store_psk(bytes(32), out, token)
    with pytest.raises(tc.TokenRefused):
        tc.TokenIdentity(out, "", token)
    for bad in (b"", bytes(31), bytes(1025), "text"):
        with pytest.raises(tc.TokenRefused):
            tc.store_psk(bad, out, token)
    assert not out.exists()


def test_record_preflight_and_inventory(tmp_path):
    token = tc.TokenKey(tmp_path / "missing", LIB, b"serial", b"x"*16, never)
    path = tmp_path / "fixture"
    raw = token._prefix(tc._PSK) + b"opaque-fixture"*9
    path.write_bytes(raw)
    pin = sha(raw)
    row, = legacy_inventory.scan(path)["runs"][0]["results"]
    assert row["ruleId"] == legacy_inventory.GAP and "opaque-fixture" not in str(row)
    with pytest.raises(tc.TokenRefused, match="pin mismatch"):
        tc.TokenPSK(path, "0"*64, token)._load()
    for mismatch in (replace(token, policy=tc.SlotPolicy.SOFTWARE_TEST),
                     replace(token, serial=b"different"), replace(token, key_id=b"y"*16)):
        with pytest.raises(tc.TokenRefused, match="Wrong token"):
            tc.TokenPSK(path, pin, mismatch)._load()
    with pytest.raises(tc.TokenRefused, match="Wrong token"):
        tc.TokenIdentity(path, pin, token).public_bundle()
    with pytest.raises(tc.TokenRefused, match="same slot policy"):
        tc.TokenPSK(path, pin, token).rewrap(tmp_path / "copy", replace(token, policy=tc.SlotPolicy.SOFTWARE_TEST))
    with pytest.raises(FileExistsError):
        tc.store_psk(bytes(32), path, token)
    assert path.read_bytes() == raw


@pytest.fixture(scope="module")
def tokens():
    paths = (os.getenv("PROTOCOL_Q_SOFTHSM"), os.getenv("PROTOCOL_Q_SOFTHSM_UTIL"))
    if not any(paths):
        pytest.skip("Set both disposable SoftHSM test paths described in docs/token-custody.md")
    assert all(paths)
    import pkcs11 as p

    with tempfile.TemporaryDirectory() as folder, pytest.MonkeyPatch.context() as patch:
        root = Path(folder)
        module, utility = root / "libsofthsm2.so", root / "softhsm2-util"
        for source, target, digest in zip(paths, (module, utility), (LIB, UTIL)):
            shutil.copyfile(source, target)
            if sha(target.read_bytes()) != digest:
                pytest.fail("Unexpected SoftHSM test binary")
            target.chmod(0o700)
        store = root / "tokens"
        store.mkdir(mode=0o700)
        conf = root / "softhsm2.conf"
        conf.write_text(f"directories.tokendir = {store}\nobjectstore.backend = file\nlog.level = ERROR\n")
        patch.setenv("SOFTHSM2_CONF", str(conf))
        # Never initialize an existing store or use ambient device paths or credentials.
        label = secrets.token_hex(8)
        pin = secrets.token_hex(8)
        subprocess.run([utility, "--module", module, "--init-token", "--free", "--label", label,
                        "--pin", pin, "--so-pin", secrets.token_hex(8)],
                       env={"SOFTHSM2_CONF": str(conf)}, check=True, capture_output=True, timeout=15)
        assert list(store.iterdir())
        lib = p.lib(str(module))
        try:
            token = lib.get_token(token_label=label)
            assert not token.slot.flags & p.SlotFlag.HW_SLOT
            a = p.Attribute
            configs = []
            with token.open(rw=True, user_pin=pin) as session:
                for variation in ({}, {}, {a.EXTRACTABLE: True}, {a.MODIFIABLE: True},
                                  {a.COPYABLE: True}, {a.SIGN: True}, {"duplicate": True}):
                    ident = os.urandom(16)
                    count = 2 if variation.pop("duplicate", False) else 1
                    for _ in range(count):
                        session.generate_key(p.KeyType.AES, 256, id=ident, store=True,
                                             capabilities=p.MechanismFlag.ENCRYPT | p.MechanismFlag.DECRYPT,
                                             template={a.PRIVATE: True, a.EXTRACTABLE: False,
                                                       a.SENSITIVE: True, a.MODIFIABLE: False,
                                                       a.COPYABLE: False, **variation})
                    configs.append(tc.TokenKey(module, LIB, token.serial, ident, lambda: pin,
                                               tc.SlotPolicy.SOFTWARE_TEST))
            yield configs
        finally:
            p.unload(str(module))


def test_software_token_policy(tokens, tmp_path):
    token = tokens[0]
    out = tmp_path / "forbidden"
    for bad in (replace(token, policy=tc.SlotPolicy.HARDWARE, get_pin=never),
                replace(token, serial=b"wrong", get_pin=never),
                replace(token, module_sha256="0"*64, get_pin=never),
                replace(token, key_id=b"x"*16), *tokens[2:]):
        with pytest.raises(tc.TokenRefused):
            tc.store_psk(bytes(32), out, bad)
        assert not out.exists()


@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
@pytest.mark.parametrize("layout", ["v1", "v2"])
def test_disposable_delivery_and_signing(tmp_path, tokens, suite, layout):
    sender, receiver = tokens[:2]
    spath, rpath = tmp_path / "sender", tmp_path / "receiver"
    sign = tc.TokenIdentity(spath, tc.create_identity("alice", spath, sender, suite=suite), sender)
    decrypt = tc.TokenIdentity(rpath, tc.create_identity("bob", rpath, receiver, suite=suite), receiver)
    for ref in (sign, decrypt):
        assert sha(ref.record.read_bytes()) == ref.pin
        assert b"PRIVATE KEY" not in ref.record.read_bytes()
        assert ref.record.stat().st_mode & 0o777 == 0o600
    apub, bpub = tmp_path / "alice.pem", tmp_path / "bob.pem"
    apub.write_bytes(sign.public_bundle())
    bpub.write_bytes(decrypt.public_bundle())
    a = Peer(*identity.single_cert(apub, "sign", tmp_path))
    b = Peer(*identity.single_cert(bpub, "decrypt", tmp_path))
    channel = Channel(a, b, layout)
    secret, psk = None, None
    if layout == "v2":
        path = tmp_path / "layer"
        secret = keys.generate_psk()
        psk = tc.TokenPSK(path, tc.store_psk(secret, path, sender), sender)
        assert secret not in path.read_bytes()
    backend = NativeBackend()
    data = b"disposable\0payload"
    wire = channel.seal_bytes(backend, data, sign, suite=suite, psk=psk)
    assert channel.open_bytes(backend, wire, decrypt, min_suite=suite, psk=secret) == data
    src, out, recovered = (tmp_path / n for n in ("source", "wire", "out"))
    src.write_bytes(data)
    assert channel.seal_file(backend, src, out, sign, suite=suite, psk=secret) == suite
    assert channel.open_file(backend, out, recovered, decrypt, min_suite=suite, psk=psk) == suite
    assert recovered.read_bytes() == data
    with pytest.raises(StorageRefused):
        channel.open_file(backend, out, recovered, decrypt, psk=psk)
    assert recovered.read_bytes() == data
    policy = SignaturePolicy(a, "test.release", suite)
    assert policy.verify_bytes(data, policy.sign_bytes(data, sign)).suite == suite
    items = {"payload": data}
    manifest = manifest_bytes(items)
    assert policy.verify_manifest(manifest, items, policy.sign_manifest(manifest, items, sign)).suite == suite
    with pytest.raises(SignatureRefused):
        policy.sign_file(src, tmp_path / "wrong", decrypt)
    assert not (tmp_path / "wrong").exists()
    out.write_bytes(damaged(wire))
    with pytest.raises(InputRefused):
        channel.open_file(backend, out, tmp_path / "refused",
                          replace(decrypt, token=replace(receiver, get_pin=never)), psk=psk)
    assert not (tmp_path / "refused").exists()


def test_migration_and_transfer(tmp_path, tokens):
    first, second = tokens[:2]
    alice = Party(tmp_path / "alice", "alice")
    bob = Party(tmp_path / "bob", "bob")
    old, new = tmp_path / "old", tmp_path / "new"
    original = alice.key.read_bytes()
    with pytest.raises(custody.CustodyRefused):
        tc.migrate_identity(alice.key, bob.pem, old, first)
    assert not old.exists()
    ref = tc.TokenIdentity(old, tc.migrate_identity(alice.key, alice.pem, old, first), first)
    assert alice.key.read_bytes() == original
    alice.key.unlink()
    alice.sign_key.unlink()
    alice.dec_key.unlink()
    transferred = tc.TokenIdentity(new, ref.rewrap(new, second), second)
    assert ref.public_bundle() == transferred.public_bundle() == alice.pem.read_bytes()
    assert sha(old.read_bytes()) == ref.pin and transferred.pin != ref.pin
    with pytest.raises(tc.TokenRefused):
        replace(transferred, token=first).public_bundle()
    policy = SignaturePolicy(Peer(alice.sign_cert, alice.sign_pin), "transfer")
    assert policy.verify_bytes(b"ok", policy.sign_bytes(b"ok", transferred)).size == 2
    secret = os.urandom(1024)
    a, b = tmp_path / "a", tmp_path / "b"
    before = tc.TokenPSK(a, tc.store_psk(secret, a, first), first)
    after = tc.TokenPSK(b, before.rewrap(b, second), second)
    assert before._load() == after._load() == secret


def test_authenticated_layers_and_no_fallback(tmp_path, tokens):
    token, other = tokens[:2]
    path = tmp_path / "psk"
    secret = os.urandom(32)
    ref = tc.TokenPSK(path, tc.store_psk(secret, path, token), token)
    raw = path.read_bytes()
    end = len(token._prefix(tc._PSK)) + 12
    # Even with an updated record digest each authenticated layer must refuse.
    for index in (end-1, end, end+47, end+48, end+60, len(raw)-1):
        changed = bytearray(raw)
        changed[index] ^= 1
        path.write_bytes(changed)
        with pytest.raises(tc.TokenRefused):
            replace(ref, pin=sha(changed))._load()
    # Relabel to a different, valid token key. Keep the original wrapped data key.
    prefix = other._prefix(tc._PSK)
    path.write_bytes(prefix + raw[len(prefix):])
    with pytest.raises(tc.TokenRefused):
        tc.TokenPSK(path, sha(path.read_bytes()), other)._load()
    path.write_bytes(raw)
    assert ref._load() == secret


def test_fresh_process_recovery_and_absent_token(tmp_path, tokens):
    """Read the record under the original and an empty disposable store in new processes."""
    import json
    import sys

    token = tokens[0]
    path = tmp_path / "record"
    secret = secrets.token_bytes(64)
    pin = tc.store_psk(secret, path, token)
    request = json.dumps([str(token.module), LIB, token.serial.hex(), token.key_id.hex(),
                          token.get_pin(), str(path), pin, sha(secret)])
    program = """
import sys, hashlib, json
from pathlib import Path
from protocol_q import token_custody as tc
module, digest, serial, ident, credential, file, pin, expected = json.load(sys.stdin)
token = tc.TokenKey(Path(module), digest, bytes.fromhex(serial), bytes.fromhex(ident),
                    lambda: credential, tc.SlotPolicy.SOFTWARE_TEST)
try:
    value = tc.TokenPSK(Path(file), pin, token)._load()
except tc.TokenRefused:
    sys.exit(2)
sys.exit(0 if hashlib.sha256(value).hexdigest() == expected else 3)
"""
    empty = tmp_path / "empty"
    empty.mkdir()
    config = tmp_path / "empty.conf"
    config.write_text(f"directories.tokendir = {empty}\nobjectstore.backend = file\nlog.level = ERROR\n")
    for conf, expected in [(os.environ["SOFTHSM2_CONF"], 0), (str(config), 2)]:
        result = subprocess.run([sys.executable, "-c", program], input=request, text=True,
                                env=dict(os.environ, SOFTHSM2_CONF=conf), timeout=15, capture_output=True)
        assert result.returncode == expected and not result.stdout and not result.stderr


def test_record_encoding_with_host_reference(tmp_path, monkeypatch):
    """Cross-check both AES-GCM layers in software with no PKCS#11 installation."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    wrapping = AESGCM(os.urandom(32))
    token = tc.TokenKey(tmp_path / "unused", LIB, b"demo", bytes(range(16)), never,
                        tc.SlotPolicy.SOFTWARE_TEST)
    prefix = (b"Protocol-Q/PKCS11/v1\0PT" +
              hashlib.sha256(b"\x04demo" + bytes(range(16))).digest())

    def process(self, header, data, *, seal):
        assert header[:-12] == prefix
        op = wrapping.encrypt if seal else wrapping.decrypt
        return op(header[-12:], data, header)

    monkeypatch.setattr(tc.TokenKey, "_process", process)
    path = tmp_path / "fixture"
    value = bytes(range(32))
    pin = tc.store_psk(value, path, token)
    wire = path.read_bytes()
    assert sha(wire) == pin and wire.startswith(prefix)
    n = len(prefix)
    dek = wrapping.decrypt(wire[n:n+12], wire[n+12:n+60], wire[:n+12])
    assert AESGCM(dek).decrypt(wire[n+60:n+72], wire[n+72:], wire[:n+72]) == value
    header = prefix + os.urandom(12)
    other_key = os.urandom(32)
    aad = header + wrapping.encrypt(header[-12:], other_key, header) + os.urandom(12)
    record = aad + AESGCM(other_key).encrypt(aad[-12:], value, aad)
    path.write_bytes(record)
    assert tc.TokenPSK(path, sha(record), token)._load() == value


def test_login_state_and_callback_refusal(tokens, tmp_path):
    from types import SimpleNamespace
    import pkcs11 as p

    token = tokens[0]
    flags = p.TokenFlag
    good = flags.TOKEN_INITIALIZED | flags.USER_PIN_INITIALIZED | flags.LOGIN_REQUIRED
    slot = SimpleNamespace(flags=p.SlotFlag.TOKEN_PRESENT)
    for state in (good & ~flags.LOGIN_REQUIRED, good | flags.USER_PIN_LOCKED,
                  good | flags.USER_PIN_FINAL_TRY, good | flags.USER_PIN_TO_BE_CHANGED,
                  good | flags.USER_PIN_COUNT_LOW):
        with pytest.raises(tc.TokenRefused):
            token._check_slot(p, SimpleNamespace(serial=token.serial, slot=slot, flags=state))

    calls = []
    out = tmp_path / "out"

    def decline():
        calls.append(1)
        with pytest.raises(tc.TokenRefused, match="busy"):
            tc.store_psk(bytes(32), out, token)
        raise RuntimeError("hidden diagnostic")

    with pytest.raises(tc.TokenRefused) as err:
        tc.store_psk(bytes(32), out, replace(token, get_pin=decline))
    assert err.value.__suppress_context__ and "hidden diagnostic" not in str(err.value)
    assert calls == [1] and not out.exists()
    assert tc.store_psk(bytes(32), out, token) == sha(out.read_bytes())


def test_rehearsal_same_host_only(tmp_path, tokens, monkeypatch, capsys):
    from tools import check_token_custody as check
    import json

    token = tokens[0]
    prompts = []

    def prompt(_):
        prompts.append(1)
        return token.get_pin()

    monkeypatch.setattr(check.getpass, "getpass", prompt)
    path = tmp_path / "exchange.json"
    opts = [str(path), "--module", str(token.module), "--module-sha256", LIB,
            "--serial-hex", token.serial.hex(), "--id-hex", token.key_id.hex()]
    assert check.main(["prepare", *opts]) == 2
    assert not prompts and not path.exists() and not capsys.readouterr().out
    opts.append("--software-test")
    assert check.main(["prepare", *opts]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["hardware_attested"] is False and receipt["slot_policy"] == "SOFTWARE_TEST"
    digest = receipt["fixture_sha256"]
    assert digest == sha(path.read_bytes()) and len(prompts) == 1
    assert check.main(["prepare", *opts]) == 2
    assert check.main(["verify", *opts, "--expect", "0"*64]) == 2
    assert not capsys.readouterr().out and len(prompts) == 1
    assert check.main(["verify", *opts, "--expect", digest]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["fixture_sha256"] == digest and second["phase"] == "verify" and len(prompts) == 2
    with pytest.raises(tc.TokenRefused):
        check.verify(tokens[1], path, digest)
    assert path.read_bytes().find(b"PRIVATE KEY") == -1


def test_operator_seed_separate_from_psk(tmp_path, tokens, monkeypatch):
    from protocol_q import operator_auth as auth

    seed = (b"1234567890"*4)[:32]
    path = tmp_path / "seed"
    pin = auth.store_token_seed(seed, path, tokens[0])
    ref = auth.TokenSeed(path, pin, tokens[0])
    assert seed not in path.read_bytes()
    with pytest.raises(tc.TokenRefused):
        tc.TokenPSK(path, pin, replace(tokens[0], get_pin=never))._load()
    store = auth.ReplayStore.create(tmp_path / "state")
    operator = auth.Operator("alice", ref)
    monkeypatch.setattr(auth, "_step", lambda: 1)
    store.enroll(operator, "46119246")
    new = tmp_path / "new"
    replacement = auth.TokenSeed(new, ref.rewrap(new, tokens[1]), tokens[1])
    with pytest.raises(auth.OperatorRefused):
        store.run(replace(operator, get_seed=replacement), "46119246", never)
    monkeypatch.setattr(auth, "_step", lambda: 1111111109 // 30)
    assert store.run(replace(operator, get_seed=replacement), "68084774", lambda: True)
