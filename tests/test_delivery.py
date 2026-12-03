import pytest

from protocol_q.comparison import BASELINES, PRIMARY, _identities
from protocol_q.delivery import ProfileMismatch, deliver_file


def test_seal_open_retry_and_corruption(provider, tmp_path):
    sender, cert, key, recipient = _identities(provider, PRIMARY, tmp_path)
    clear, wire, recovered = (tmp_path / n for n in ("source", "wire", "recovered"))
    clear.write_bytes(b"\x00\xffAtlas package bytes\x00")
    deliver_file(provider, "seal", clear, wire, recipient, cert, sender)
    deliver_file(provider, "open", wire, recovered, recipient, cert, key)
    assert recovered.read_bytes() == clear.read_bytes()
    with pytest.raises(FileExistsError):
        deliver_file(provider, "open", wire, recovered, recipient, cert, key)
    b = wire.read_bytes()
    wire.write_bytes(b[:-1] + bytes([b[-1] ^ 1]))
    denied = tmp_path / "denied"
    with pytest.raises((ValueError, RuntimeError)):
        deliver_file(provider, "open", wire, denied, recipient, cert, key)
    assert not denied.exists()


def test_signed_classical_inner_refused(provider, tmp_path):
    classic = tmp_path / "classic"
    classic.mkdir()
    _, _, rsa_key, rsa_recipient = _identities(provider, BASELINES[0], classic)
    signer, cert, _, _ = _identities(provider, PRIMARY, tmp_path)
    inner = provider.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                          "-recip", rsa_recipient, *BASELINES[0].recipient_options], b"public control")
    wire = provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-outform", "DER",
                         "-signer", cert, "-inkey", signer], inner)
    source, output = tmp_path / "wire", tmp_path / "output"
    source.write_bytes(wire)
    with pytest.raises(ProfileMismatch):
        deliver_file(provider, "open", source, output, rsa_recipient, cert, rsa_key)
    assert not output.exists()
