from pathlib import Path
from types import ModuleType
import sys

import pytest

from protocol_q.sdk import Channel, DeliveryRefused, Peer


def test_pinned_channel(tmp_path, monkeypatch):
    sender = Peer(Path("sender.pem"), "A" * 64)
    recipient = Peer(Path("recipient.pem"), "b" * 64)
    with pytest.raises(ValueError):
        Peer(Path("bad"), "")
    with pytest.raises(ValueError):
        Channel(sender, recipient, "auto")
    channel = Channel(sender, recipient, "v2")
    calls = []
    delivery = ModuleType("protocol_q.delivery")

    def record(*args, **kwargs):
        calls.append((args, kwargs))
        if args[1] == "open":
            raise ValueError("refused")
        return "v1"

    delivery.deliver_file = record
    monkeypatch.setitem(sys.modules, delivery.__name__, delivery)
    source, output, key = (tmp_path / name for name in ("in", "out", "key"))
    assert channel.seal_file("provider", source, output, key) == "v1"
    args, options = calls[0]
    assert args == ("provider", "seal", source, output, recipient.certificate,
                    sender.certificate, key)
    assert options == dict(profile="v2", sender_sha256="a" * 64,
                           recipient_sha256="b" * 64, suite="v1", psk=None)
    with pytest.raises(DeliveryRefused):
        channel.open_file("provider", source, output, key, min_suite="v1")
    assert calls[1][1]["min_suite"] == "v1"
    assert len(calls) == 2
    assert not output.exists()


@pytest.fixture
def peers(tmp_path):
    from native_helpers import Party

    a = Party(tmp_path / "sender", "alice")
    b = Party(tmp_path / "recipient", "bob")
    return Channel(Peer(a.sign_cert, a.sign_pin.upper()), Peer(b.enc_cert, b.enc_pin), "v2"), a, b


@pytest.mark.parametrize("layout,psk", [("v1", None), ("v2", None), ("v2", bytes(range(32)))])
@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
@pytest.mark.parametrize("engine", ["native", "openssl"])
def test_memory_and_file_agree(request, tmp_path, layout, psk, suite, engine):
    from native_helpers import Party
    from protocol_q.native import NativeBackend

    native = NativeBackend()
    other = request.getfixturevalue("provider") if engine == "openssl" else native
    a = Party(tmp_path / "sender", "alice", suite=suite)
    b = Party(tmp_path / "recipient", "bob", suite=suite)
    channel = Channel(Peer(a.sign_cert, a.sign_pin), Peer(b.enc_cert, b.enc_pin), layout)
    source, wire, recovered = (tmp_path / name for name in ("source", "wire", "recovered"))
    data = b"\x00\xff\r\n\x00"
    source.write_bytes(data)
    assert channel.seal_file(other, source, wire, a.sign_key, suite=suite, psk=psk) == suite
    assert channel.open_bytes(native, wire.read_bytes(), b.dec_key, min_suite=suite, psk=psk) == data
    wire.write_bytes(channel.seal_bytes(native, data, a.sign_key, suite=suite, psk=psk))
    assert channel.open_file(other, wire, recovered, b.dec_key, min_suite=suite, psk=psk) == suite
    assert recovered.read_bytes() == data


def test_refusals_do_not_publish(peers, tmp_path):
    from dataclasses import replace
    from native_helpers import damaged
    from protocol_q.native import NativeBackend
    from protocol_q.sdk import InputRefused, StorageRefused

    channel, a, b = peers
    engine = NativeBackend()
    psk = bytes(range(32))
    wire = channel.seal_bytes(engine, b"", a.sign_key, psk=psk)
    assert channel.open_bytes(engine, wire, b.dec_key, psk=psk) == b""
    source, output = tmp_path / "wire", tmp_path / "result"
    for reader, data, key, secret, floor in [
        (replace(channel, sender=Peer(a.sign_cert, "0" * 64)), wire, b.dec_key, psk, None),
        (replace(channel, recipient=Peer(b.enc_cert, "0" * 64)), wire, b.dec_key, psk, None),
        (channel, damaged(wire), b.dec_key, psk, None),
        (channel, wire, a.dec_key, psk, None),
        (channel, wire, b.dec_key, bytes(32), None),
        (channel, wire, b.dec_key, None, None),
        (channel, wire, b.dec_key, psk, "cnsa2"),
        (channel, channel.seal_bytes(engine, b"", a.sign_key), b.dec_key, psk, None),
    ]:
        source.write_bytes(data)
        with pytest.raises(InputRefused):
            reader.open_bytes(engine, data, key, psk=secret, min_suite=floor)
        with pytest.raises(InputRefused):
            reader.open_file(engine, source, output, key, psk=secret, min_suite=floor)
        assert not output.exists()
    output.write_bytes(b"keep")
    with pytest.raises(StorageRefused):
        channel.open_file(engine, source, output, b.dec_key)
    assert output.read_bytes() == b"keep"


def test_limits_and_provider_errors(peers, tmp_path, monkeypatch):
    from subprocess import TimeoutExpired
    from protocol_q.delivery import V2_FILE_LIMIT
    from protocol_q.native import NativeBackend
    from protocol_q.psk import OVERHEAD
    from protocol_q.sdk import InputRefused, ProviderRefused, StorageRefused

    channel, a, _ = peers
    engine = NativeBackend()
    for psk in (b"", bytes(31), bytes(1025), bytearray(32)):
        with pytest.raises(InputRefused):
            channel.seal_bytes(engine, b"x", a.sign_key, psk=psk)
    with pytest.raises(InputRefused):
        channel.seal_bytes(engine, bytes(V2_FILE_LIMIT - OVERHEAD + 1), a.sign_key, psk=bytes(32))
    with pytest.raises(InputRefused):
        channel.open_bytes(engine, tmp_path, a.dec_key)
    with pytest.raises(StorageRefused):
        channel.seal_bytes(engine, b"x", tmp_path / "missing")

    def timeout(*args):
        raise TimeoutExpired("provider", 30)

    monkeypatch.setattr(engine, "encrypt_cms", timeout)
    source, output = tmp_path / "source", tmp_path / "wire"
    source.write_bytes(b"x")
    with pytest.raises(ProviderRefused):
        channel.seal_file(engine, source, output, a.sign_key)
    assert not output.exists()


def test_memory_never_publishes_and_checks_both_pins(peers, monkeypatch):
    from dataclasses import replace
    from protocol_q.native import NativeBackend
    from protocol_q.sdk import InputRefused

    channel, a, b = peers
    engine = NativeBackend()
    monkeypatch.setattr("os.link", lambda *args: pytest.fail("memory operation linked a file"))
    for layout in ("v1", "v2"):
        writer = replace(channel, profile=layout)
        wire = writer.seal_bytes(engine, b"payload", a.sign_key)
        assert writer.open_bytes(engine, wire, b.dec_key) == b"payload"
        for role in ("sender", "recipient"):
            wrong = replace(writer, **{role: replace(getattr(writer, role), sha256="0" * 64)})
            with pytest.raises(InputRefused):
                wrong.seal_bytes(engine, b"payload", a.sign_key)
            with pytest.raises(InputRefused):
                wrong.open_bytes(engine, wire, b.dec_key)
    with pytest.raises(InputRefused):
        replace(channel, profile="v1").seal_bytes(engine, b"", a.sign_key, psk=bytes(32))
