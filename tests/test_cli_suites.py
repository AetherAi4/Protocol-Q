"""The standalone CLI selects suites by name and refuses a downgrade without writing output."""
import json
import os
import subprocess
import sys

from protocol_q.comparison import CNSA2, PRIMARY, _identities


def _cli(provider, *args):
    return subprocess.run([sys.executable, "-m", "protocol_q", *map(str, args)], capture_output=True,
                          env={**os.environ}, timeout=120, check=False)


def _flags(provider, recipient, cert, key):
    return ["--openssl", provider.path, "--sha256", provider.sha256, "--sender-cert", cert,
            "--recipient-cert", recipient, "--key", key]


def test_cli_cnsa2_round_trip_and_downgrade(provider, tmp_path):
    c2, v1 = tmp_path / "c2", tmp_path / "v1"
    c2.mkdir(), v1.mkdir()
    signer, cert, key, recipient = _identities(provider, CNSA2, c2)
    clear = tmp_path / "clear"
    clear.write_bytes(b"cli payload\n")
    sealed = _cli(provider, "seal", *_flags(provider, recipient, cert, signer), "--suite", "cnsa2",
                  clear, tmp_path / "c2.der")
    assert sealed.returncode == 0, sealed.stderr
    assert json.loads(sealed.stdout)["suite"] == "cnsa2"
    opened = _cli(provider, "open", *_flags(provider, recipient, cert, key), "--min-suite", "cnsa2",
                  tmp_path / "c2.der", tmp_path / "c2.out")
    assert opened.returncode == 0, opened.stderr
    assert json.loads(opened.stdout)["suite"] == "cnsa2"
    assert (tmp_path / "c2.out").read_bytes() == clear.read_bytes()

    vsigner, vcert, vkey, vrecipient = _identities(provider, PRIMARY, v1)
    assert _cli(provider, "seal", *_flags(provider, vrecipient, vcert, vsigner), clear,
                tmp_path / "v1.der").returncode == 0
    refused = _cli(provider, "open", *_flags(provider, vrecipient, vcert, vkey), "--min-suite", "cnsa2",
                   tmp_path / "v1.der", tmp_path / "v1.out")
    assert refused.returncode != 0 and b"below the required minimum cnsa2" in refused.stderr
    assert not (tmp_path / "v1.out").exists()
