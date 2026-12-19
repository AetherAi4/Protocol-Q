"""Disposable Q02 fixtures. No caller-supplied root or KDF costs in the public API."""
from dataclasses import replace
import hashlib
import hmac
import os
from types import SimpleNamespace

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import pytest

from protocol_q import custody, identity, keys, passwords
from protocol_q.native import NativeBackend
from protocol_q.sdk import Channel, InputRefused, Peer

PASSWORD = b"test only\0password\xff\n"
# argon2-cffi 25.1.0 hash_secret(b"fixture only", bytes(range(16)), 3, 65536, 4, 32, Type.ID)
PHC = ("$argon2id$v=19$m=65536,t=3,p=4$AAECAwQFBgcICQoLDA0ODw$"
       "lcYocQGaiEvJ/QlaEtkLce780IddhxQLWMdviB3WqCk")


def test_password_verification():
    assert passwords.verify_password(b"fixture only", PHC)
    assert not passwords.verify_password(b"not the fixture", PHC)
    a, b = passwords.hash_password(PASSWORD), passwords.hash_password(PASSWORD)
    assert a != b and passwords.verify_password(PASSWORD, a)
    assert not passwords.verify_password(PASSWORD.rstrip(), a)
    assert not passwords.verify_password(PASSWORD.split(b"\0")[0], b)


def test_verifier_costs_are_not_input(monkeypatch):
    monkeypatch.setattr(passwords, "Argon2id", None)
    for record in (PHC.replace("65536", "4294967295"), PHC.replace("t=3", "t=1"),
                   PHC.replace("p=4", "p=1"), PHC.replace("id$", "i$"),
                   PHC.replace("v=19", "v=16"), PHC + "\n", PHC[:-1], None, b""):
        with pytest.raises(passwords.PasswordRefused):
            passwords.verify_password(PASSWORD, record)


def test_no_password_fallback_or_publication(monkeypatch, tmp_path):
    path = tmp_path / "record"
    for value in (b"", bytes(1025), bytearray(PASSWORD), "password", None):
        with pytest.raises(passwords.PasswordRefused):
            passwords.hash_password(value)
        with pytest.raises(passwords.PasswordRefused):
            keys.create_identity("alice", path, value)
    for suite in ("slh192", "auto"):
        with pytest.raises(keys.KeyRefused):
            keys.create_identity("alice", path, PASSWORD, suite=suite)
    for bad in (bytes(31), bytes(1025), bytearray(32)):
        with pytest.raises(keys.KeyRefused):
            keys.store_psk(bad, path, PASSWORD)

    def unavailable(**kwargs):
        raise UnsupportedAlgorithm("fixture")

    monkeypatch.setattr(passwords, "Argon2id", unavailable)
    with pytest.raises(passwords.PasswordRefused):
        keys.store_psk(bytes(32), path, PASSWORD)
    assert not list(tmp_path.iterdir())


def test_domain_separation_under_identical_entropy(monkeypatch):
    # Compute RFC 5869 extract and one expand block with the standard library.
    root = bytes(range(64))
    prk = hmac.digest(b"Protocol-Q/keygen/v1\x00", root, "sha512")

    def expected(label, size):
        return hmac.digest(prk, label + b"\x01", "sha512")[:size]

    monkeypatch.setattr(keys, "os", SimpleNamespace(urandom=lambda n: root[:n]))
    generated = set()
    for suite, sign_id, kem_id, signer, recipient in (
        ("v1", "3.18", "4.2", mldsa.MLDSA65PrivateKey, mlkem.MLKEM768PrivateKey),
        ("cnsa2", "3.19", "4.3", mldsa.MLDSA87PrivateKey, mlkem.MLKEM1024PrivateKey),
    ):
        private, _ = keys._new_identity("fixture", suite)
        signing, decrypting = [load_pem_private_key(block, None)
                               for block in identity.PEM_KEY.findall(private)]
        prefix = f"delivery/{suite}/"
        oid = "2.16.840.1.101.3.4."
        sign_seed = expected((prefix + "sign/" + oid + sign_id).encode(), 32)
        kem_seed = expected((prefix + "decrypt/" + oid + kem_id).encode(), 64)
        for key, seed, cls in ((signing, sign_seed, signer), (decrypting, kem_seed, recipient)):
            assert key.public_key() == cls.from_seed_bytes(seed).public_key()
            generated.add(seed[:32])
    assert keys.generate_psk() == expected(b"delivery/v2/psk", 32)
    generated.add(keys.generate_psk())
    assert len(generated) == 5


def test_psk_storage_authentication_and_pinning(tmp_path):
    path = tmp_path / "psk"
    secret = b"\x00" + keys.generate_psk() + b"\n"
    pin = keys.store_psk(secret, path, PASSWORD)
    stored = path.read_bytes()
    assert pin == hashlib.sha256(stored).hexdigest()
    assert secret not in stored and PASSWORD not in stored
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    ref = keys.PasswordPSK(path, pin.upper(), lambda: PASSWORD)
    assert ref._load() == secret
    with pytest.raises(FileExistsError):
        keys.store_psk(secret, path, PASSWORD)
    assert path.read_bytes() == stored
    with pytest.raises(keys.KeyRefused):
        replace(ref, get_password=lambda: b"wrong")._load()

    def never():
        pytest.fail("asked for a password before checking the record")

    with pytest.raises(keys.KeyRefused):
        keys.PasswordIdentity(path, pin, never).public_bundle()
    with pytest.raises(keys.KeyRefused):
        keys.PasswordPSK(path, "0" * 64, never)._load()
    for index in (len(keys._MAGIC) + 1, keys._HEADER - 1, keys._HEADER, -1):
        changed = bytearray(stored)
        changed[index] ^= 1
        path.write_bytes(changed)
        with pytest.raises(keys.KeyRefused):
            replace(ref, pin=hashlib.sha256(changed).hexdigest())._load()
    path.write_bytes(bytes(custody._LIMIT + 1))
    with pytest.raises(custody.CustodyRefused):
        replace(ref, get_password=never)._load()


def test_password_domains_cannot_be_exchanged():
    salt = bytes(range(16))
    values = {passwords._kdf(salt, domain=domain).derive(PASSWORD)
              for domain in (None, keys._MAGIC + b"I", keys._MAGIC + b"P")}
    assert len(values) == 3


def test_no_publication_on_readback_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(keys, "_unlock", lambda *args: b"bad")
    with pytest.raises(keys.KeyRefused):
        keys.store_psk(keys.generate_psk(), tmp_path / "secret", PASSWORD)
    assert not list(tmp_path.iterdir())


def _party(root, name, role, suite):
    folder = root / name
    folder.mkdir()
    record = folder / "identity.pq"
    pin = keys.create_identity(name, record, PASSWORD, suite=suite)
    ref = keys.PasswordIdentity(record, pin, lambda: PASSWORD)
    assert b"PRIVATE KEY" not in record.read_bytes()
    assert list(folder.iterdir()) == [record]
    public = folder / "public.pem"
    public.write_bytes(ref.public_bundle())
    assert b"PRIVATE KEY" not in public.read_bytes()
    return ref, Peer(*identity.single_cert(public, role, folder))


@pytest.mark.parametrize("suite,layout", [("v1", "v1"), ("cnsa2", "v2")])
def test_pinned_delivery_and_refusals(tmp_path, suite, layout):
    sender, a = _party(tmp_path, "alice", "sign", suite)
    recipient, b = _party(tmp_path, "bob", "decrypt", suite)
    channel = Channel(a, b, layout)
    backend = NativeBackend()
    psk = None
    if layout == "v2":
        path = tmp_path / "psk"
        pin = keys.store_psk(keys.generate_psk(), path, PASSWORD)
        psk = keys.PasswordPSK(path, pin, lambda: PASSWORD)
    source, wire, out = (tmp_path / name for name in ("source", "wire", "out"))
    data = b"fixture\x00\xff"
    source.write_bytes(data)
    assert channel.seal_file(backend, source, wire, sender, suite=suite, psk=psk) == suite
    assert channel.open_bytes(backend, wire.read_bytes(), recipient, min_suite=suite, psk=psk) == data
    with pytest.raises(InputRefused):
        channel.open_file(backend, wire, out, replace(recipient, get_password=lambda: b"wrong"), psk=psk)
    with pytest.raises(InputRefused):
        channel.seal_file(backend, source, out, recipient, suite=suite, psk=psk)
    if psk:
        with pytest.raises(InputRefused):
            channel.open_file(backend, wire, out, recipient, psk=replace(psk, get_password=lambda: b"wrong"))
    assert not out.exists()
    broken = wire.read_bytes()[:-1] + bytes([wire.read_bytes()[-1] ^ 1])
    with pytest.raises(InputRefused):
        channel.open_bytes(backend, broken, replace(recipient, get_password=lambda: pytest.fail("early unlock")))
    wire.write_bytes(channel.seal_bytes(backend, data, sender, suite=suite, psk=psk))
    assert channel.open_file(backend, wire, out, recipient, psk=psk) == suite
    assert out.read_bytes() == data
    assert not list(tmp_path.rglob("*.key"))


def test_password_psk_vector_and_relabel(tmp_path):
    # Argon2id via argon2-cffi 25.1.0 core with ad=b"Protocol-Q/password/v1\0P",
    # salt=bytes(range(16)), nonce=bytes(range(12)), then cryptography AESGCM.
    record = bytes.fromhex(
        "50726f746f636f6c2d512f70617373776f72642f76310050"
        "000102030405060708090a0b0c0d0e0f000102030405060708090a0b"
        "c991b2beaeb0f78da5d9934fa2c68259f62f0ddb36d0ad74e51ed0f2290c202d"
        "bf4517bac6dfabf36b22f75c063f6c6e")
    path = tmp_path / "vector"
    path.write_bytes(record)
    ref = keys.PasswordPSK(path, hashlib.sha256(record).hexdigest(), lambda: b"fixture only")
    assert ref._load() == bytes(range(32))
    changed = record.replace(b"\x00P", b"\x00I", 1)
    path.write_bytes(changed)
    with pytest.raises(keys.KeyRefused, match="Password or record refused"):
        keys.PasswordIdentity(path, hashlib.sha256(changed).hexdigest(), ref.get_password).public_bundle()
