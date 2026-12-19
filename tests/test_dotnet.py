"""Q07 installed NuGet package versus disposable Python native SDK deliveries."""
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

import pytest

from native_helpers import Party, damaged
from protocol_q.native import NativeBackend
from protocol_q.sdk import Channel, Peer


@pytest.fixture(scope="module")
def consumer(tmp_path_factory):
    if os.environ.get("PROTOCOL_Q_DOTNET") != "1":
        pytest.skip("Set PROTOCOL_Q_DOTNET=1 to pack and test with the .NET 10 SDK")
    root = tmp_path_factory.mktemp("nuget")
    projects = root / "dotnet"
    shutil.copytree(Path(__file__).resolve().parents[1] / "dotnet", projects,
                    ignore=shutil.ignore_patterns("obj", "bin", "*.nupkg"))
    feed = root / "feed"
    feed.mkdir()
    (root / "NuGet.Config").write_text(
        '<configuration><packageSources><clear/><add key="fixture" value="./feed"/>'
        '</packageSources></configuration>', encoding="utf-8")
    env = dict(os.environ, NUGET_PACKAGES=str(root / "cache"), DOTNET_CLI_HOME=str(root),
               DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1",
               DOTNET_GENERATE_ASPNET_CERTIFICATE="false")

    def build(*args):
        subprocess.run(["dotnet", *args, "-c", "Release", "-p:NuGetAudit=false"],
                       cwd=projects, env=env, check=True, timeout=120)

    build("pack", "Aether.ProtocolQ", "-o", str(feed))
    package, = feed.glob("*.nupkg")
    with zipfile.ZipFile(package) as archive:
        name = "lib/net10.0/Aether.ProtocolQ.dll"
        assert name in archive.namelist()
        assert not any(p.endswith((".pem", ".key", ".pfx", ".der")) for p in archive.namelist())
        library = archive.read(name)
    build("build", "Interop")
    output = projects / "Interop/bin/Release/net10.0"
    assert (output / "Aether.ProtocolQ.dll").read_bytes() == library

    def run(channel, suite, action, key, source, output, secret=None, *, refused=None):
        args = [channel.sender.certificate, channel.sender.sha256, channel.recipient.certificate,
                channel.recipient.sha256, channel.profile, suite, action, key, source, output]
        if secret is not None:
            args.append(secret)
        result = subprocess.run(["dotnet", output_dll, *args], env=env, cwd=root,
                                capture_output=True, timeout=45)
        if refused:
            assert result.returncode == 2 and not result.stdout, result.stderr
            assert result.stderr == refused.encode()
        else:
            assert result.returncode == 0 and not result.stderr, result.stderr
        return result.stdout

    output_dll = output / "Interop.dll"
    return run


def peers(folder, suite, layout):
    a = Party(folder / "a", "alice", suite=suite)
    b = Party(folder / "b", "bob", suite=suite)
    channel = Channel(Peer(a.sign_cert, a.sign_pin.upper()), Peer(b.enc_cert, b.enc_pin), layout)
    return channel, a, b


@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
@pytest.mark.parametrize("layout,psk", [("v1", None), ("v2", None), ("v2", bytes(range(32)))])
def test_both_directions(consumer, tmp_path, suite, layout, psk):
    channel, a, b = peers(tmp_path, suite, layout)
    source, wire, result = [tmp_path / name for name in ("source", "wire", "result")]
    secret = None
    if psk:
        secret = tmp_path / "psk"
        secret.write_bytes(psk)
    native = NativeBackend()
    for suffix, data in [("", b"\x00\xff\r\n" * 32769), ("-bytes", b"binary\0\xff"), ("-bytes", b"")]:
        source.write_bytes(data)
        sealed = consumer(channel, suite, "seal"+suffix, a.sign_key, source, wire, secret)
        if not suffix:
            assert sealed.lower() == suite.encode()
            sealed = wire.read_bytes()
            wire.unlink()
        assert channel.open_bytes(native, sealed, b.dec_key, min_suite=suite, psk=psk) == data
        wire.write_bytes(channel.seal_bytes(native, data, a.sign_key, suite=suite, psk=psk))
        opened = consumer(channel, suite, "open"+suffix, b.dec_key, wire, result, secret)
        if not suffix:
            assert opened.lower() == suite.encode()
            assert result.read_bytes() == data
            if os.name != "nt":
                assert result.stat().st_mode & 0o777 == 0o600
            result.unlink()
        else:
            assert opened == data and not result.exists()
        wire.unlink()


def test_policy_refusals_and_collisions(consumer, tmp_path):
    from dataclasses import replace

    channel, a, b = peers(tmp_path, "v1", "v2")
    source, result, secret = [tmp_path / name for name in ("source", "result", "secret")]
    native = NativeBackend()
    wire = channel.seal_bytes(native, b"test", a.sign_key)
    psk = bytes(range(32))
    layered = channel.seal_bytes(native, b"test", a.sign_key, psk=psk)
    secret.write_bytes(b"x"*32)
    bad_sign = replace(channel, sender=Peer(a.sign_cert, "0"*64))
    bad_recipient = replace(channel, recipient=Peer(b.enc_cert, "0"*64))
    legacy = replace(channel, profile="v1")
    missing = tmp_path / "missing"
    for policy, suite, data, key, psk_path in [
        (bad_sign, "v1", wire, b.dec_key, None),
        (bad_recipient, "v1", wire, b.dec_key, None),
        (channel, "cnsa2", wire, b.dec_key, None),
        (legacy, "v1", wire, b.dec_key, None),
        (channel, "v1", wire, a.dec_key, None),
        (channel, "v1", wire, b.dec_key, secret),
        (channel, "v1", layered, b.dec_key, None),
        (channel, "v1", layered, b.dec_key, secret),
        (channel, "v1", damaged(wire), missing, None),  # signature before private key I/O
        (channel, "v1", wire+b"\x00", b.dec_key, None),
        (channel, "v1", wire[:-1], b.dec_key, None),
        (channel, "v1", b"", b.dec_key, None),
    ]:
        source.write_bytes(data)
        for action in ("open", "open-bytes"):
            consumer(policy, suite, action, key, source, result, psk_path, refused="Input")
            assert not result.exists()
    source.write_bytes(wire)
    for policy, suite, key, psk_path in [
        (bad_sign, "v1", a.sign_key, None), (bad_recipient, "v1", a.sign_key, None),
        (legacy, "v1", a.sign_key, secret), (channel, "cnsa2", a.sign_key, None),
        (channel, "v1", b.sign_key, None),
    ]:
        consumer(policy, suite, "seal", key, source, result, psk_path, refused="Input")
        assert not result.exists()
    consumer(channel, "v1", "open", missing, source, result, refused="Storage")
    assert not result.exists()
    result.write_bytes(b"sentinel")
    before = set(tmp_path.iterdir())
    for action, key in [("open", b.dec_key), ("seal", a.sign_key)]:
        consumer(channel, "v1", action, key, source, result, refused="Storage")
        assert result.read_bytes() == b"sentinel" and set(tmp_path.iterdir()) == before


def test_signed_inner_faults(consumer, tmp_path):
    from pyasn1.codec.der import encoder
    from pyasn1_alt_modules import rfc5083
    from protocol_q.delivery import _check_inner, _pack_frame
    from protocol_q.provider import PROFILES

    channel, a, b = peers(tmp_path, "v1", "v2")
    native = NativeBackend()
    source, result = tmp_path / "wire", tmp_path / "result"
    sender, recipient = bytes.fromhex(a.sign_pin), bytes.fromhex(b.enc_pin)
    frame = _pack_frame(b"test", sender, recipient)

    def inner(clear):
        return _check_inner(native.encrypt_cms(clear, b.enc_cert), PROFILES["v1"])[1]

    def reject(env):
        source.write_bytes(native.sign_cms(encoder.encode(env), a.sign_cert, a.sign_key,
                                          econtent_type=str(rfc5083.id_ct_authEnvelopedData)))
        consumer(channel, "v1", "open", b.dec_key, source, result, refused="Input")
        assert not result.exists()

    for clear in [_pack_frame(b"test", recipient, sender), frame+b"!", frame[:77], b"",
                  _pack_frame(b"test", sender, sender), _pack_frame(b"test", recipient, recipient)]:
        reject(inner(clear))
    env = inner(frame)
    env["mac"] = damaged(bytes(env["mac"]))
    reject(env)
    env = inner(frame)
    ori = env["recipientInfos"][0]["ori"]
    ori["oriValue"] = damaged(bytes(ori["oriValue"]))  # wrapped CEK
    reject(env)
    env = inner(frame)
    env["version"] = 1
    reject(env)


def test_limits_and_leaf_substitution(consumer, tmp_path):
    from protocol_q.delivery import ENVELOPE_LIMIT, V2_FILE_LIMIT

    channel, a, b = peers(tmp_path, "v1", "v2")
    source, result, secret = [tmp_path / name for name in ("source", "result", "psk")]
    for action, size, key in [("seal", V2_FILE_LIMIT+1, a.sign_key),
                              ("open", ENVELOPE_LIMIT+1, b.dec_key)]:
        with source.open("wb") as stream:
            stream.truncate(size)
        consumer(channel, "v1", action, key, source, result, refused="Input")
        assert not result.exists()
    source.write_bytes(b"example")
    for size in [0, 31, 1025]:
        secret.write_bytes(bytes(size))
        consumer(channel, "v1", "seal", a.sign_key, source, result, secret, refused="Input")
        assert not result.exists()
    for path in (a.sign_cert, b.enc_cert, a.sign_key):
        original = path.read_bytes()
        path.write_bytes(original+original)
        consumer(channel, "v1", "seal", a.sign_key, source, result, refused="Input")
        assert not result.exists()
        path.write_bytes(original)


@pytest.mark.parametrize("suite", ["v1", "cnsa2"])
def test_pinned_openssl_opens_dotnet(consumer, provider, tmp_path, suite):
    channel, a, b = peers(tmp_path, suite, "v2")
    source, result = tmp_path / "source", tmp_path / "result"
    source.write_bytes(b"binary\0payload\xff")
    consumer(channel, suite, "seal", a.sign_key, source, result)
    assert channel.open_bytes(provider, result.read_bytes(), b.dec_key, min_suite=suite) == source.read_bytes()


def test_v2_psk_boundary(consumer, tmp_path):
    from protocol_q.delivery import V2_FILE_LIMIT
    from protocol_q.psk import OVERHEAD

    channel, a, b = peers(tmp_path, "cnsa2", "v2")
    source, wire, secret = [tmp_path / name for name in ("source", "wire", "psk")]
    secret.write_bytes(bytes(range(256))*4)
    with source.open("wb") as stream:
        stream.truncate(V2_FILE_LIMIT - OVERHEAD + 1)
    consumer(channel, "cnsa2", "seal", a.sign_key, source, wire, secret, refused="Input")
    assert not wire.exists()
    with source.open("wb") as stream:
        stream.truncate(V2_FILE_LIMIT - OVERHEAD)
    consumer(channel, "cnsa2", "seal", a.sign_key, source, wire, secret)
    assert channel.open_bytes(NativeBackend(), wire.read_bytes(), b.dec_key,
                              min_suite="cnsa2", psk=secret.read_bytes()) == source.read_bytes()
