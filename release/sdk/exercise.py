"""Installed preview only. Disposable local peers, no exported keys."""
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import statistics
import subprocess
import sys
from time import perf_counter_ns

from cryptography.hazmat.backends.openssl.backend import backend
import protocol_q
from protocol_q.identity import keygen, operation_files, single_cert
from protocol_q.native import NativeBackend
from protocol_q.sdk import Channel, Peer


def require(condition):
    if not condition:
        raise RuntimeError("installed SDK check failed")


@contextmanager
def peer(name, suite, role):
    folder = Path(suite) / name
    folder.mkdir(parents=True)
    key, pem, _ = keygen(name, folder, suite, "native", None)
    with operation_files(pem, key, role) as (_, secret):
        yield Peer(*single_cert(pem, role, folder)), secret


def benchmark(channel, suite, sign, decrypt, psk, size):
    data = (bytes(range(256)) * ((size + 255) // 256))[:size]
    native = NativeBackend()
    seal, opened, lengths = [], [], []
    for trial in range(12):
        start = perf_counter_ns()
        wire = channel.seal_bytes(native, data, sign, suite=suite, psk=psk)
        middle = perf_counter_ns()
        recovered = channel.open_bytes(native, wire, decrypt, min_suite=suite, psk=psk)
        end = perf_counter_ns()
        require(recovered == data)
        if trial:
            seal.append(middle - start)
            opened.append(end - middle)
            lengths.append(len(wire))
    return dict(payload_bytes=size, envelope_bytes=[min(lengths), max(lengths)],
                median_seal_ns=statistics.median(seal), median_open_ns=statistics.median(opened))


def exchange(adapter, channel, suite, sign, decrypt, psk):
    source, wire, result, secret = map(Path, ("source", "wire", "result", "psk"))
    data = bytes(range(256)) * 513
    source.write_bytes(data)
    options = []
    if psk:
        secret.write_bytes(psk)
        options.append(secret)
    sender, recipient = channel.sender, channel.recipient

    def dotnet(action, key, src, dst, refused=False):
        args = ["dotnet", adapter, sender.certificate, sender.sha256, recipient.certificate,
                recipient.sha256, channel.profile, suite, action, key, src, dst, *options]
        process = subprocess.run(args, timeout=45, capture_output=True)
        if refused:
            require((process.returncode, process.stdout, process.stderr) == (2, b"", b"Input"))
            require(not dst.exists())
        else:
            require(process.returncode == 0 and not process.stderr and process.stdout.lower() == suite.encode())

    native = NativeBackend()
    dotnet("seal", sign, source, wire)
    require(channel.open_file(native, wire, result, decrypt, min_suite=suite, psk=psk) == suite)
    require(result.read_bytes() == data)
    result.unlink()
    wire.unlink()
    require(channel.seal_file(native, source, wire, sign, suite=suite, psk=psk) == suite)
    dotnet("open", decrypt, wire, result)
    require(result.read_bytes() == data)
    result.unlink()
    sealed = wire.read_bytes()
    wire.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    dotnet("open", decrypt, wire, result, refused=True)
    wire.unlink()
    secret.unlink(missing_ok=True)


def main():
    require(sys.prefix != sys.base_prefix and Path(protocol_q.__file__).resolve().is_relative_to(sys.prefix))
    rows = []
    for suite in ("v1", "cnsa2"):
        with peer("alice", suite, "sign") as (sender, sign), peer("bob", suite, "decrypt") as (bob, decrypt):
            for layout, psk in (("v1", None), ("v2", None), ("v2", secrets.token_bytes(32))):
                channel = Channel(sender, bob, layout)
                exchange(sys.argv[1], channel, suite, sign, decrypt, psk)
                timings = [benchmark(channel, suite, sign, decrypt, psk, n) for n in (0, 1024, 1048576)]
                rows.append(dict(layout=layout, suite=suite, psk=bool(psk), python_to_dotnet=True,
                                 dotnet_to_python=True, dotnet_tamper_refused=True, timings=timings))
    print(json.dumps(dict(native_openssl=backend.openssl_version_text(), warmups=1, samples=11, rows=rows)))


if __name__ == "__main__":
    main()
