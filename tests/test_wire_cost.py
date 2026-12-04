"""Account for the public wire bytes and measure matched CMS delivery sizes."""
import json
from pathlib import Path

import pytest
from pyasn1_alt_modules import rfc5083, rfc5652, rfc9629

from protocol_q import comparison
from protocol_q.delivery import _content, _der


def test_frozen_wire_byte_accounting():
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "protocol-q-v1"
    wire = (fixture / "envelope.der").read_bytes()
    signed = _content(wire, rfc5652.id_signedData, rfc5652.SignedData())
    signature = signed["signerInfos"][0]["signature"].asOctets()
    inner = signed["encapContentInfo"]["eContent"].asOctets()
    envelope = _content(inner, rfc5083.id_ct_authEnvelopedData, rfc5083.AuthEnvelopedData())
    kem_info = envelope["recipientInfos"][0]["ori"]["oriValue"].asOctets()
    kem = _der(kem_info, rfc9629.KEMRecipientInfo())
    ciphertext = kem["kemct"].asOctets()
    body = envelope["authEncryptedContentInfo"]["encryptedContent"].asOctets()

    assert len(signature) == 3309  # ML-DSA-65, FIPS 204 Table 2
    assert len(ciphertext) == 1088  # ML-KEM-768, FIPS 203 Table 3
    assert len(body) == len(comparison.PAYLOAD) == 43
    # Remaining bytes include the wrapped key, nonce, GCM tag, identities and DER framing.
    assert len(wire) - len(signature) - len(ciphertext) - len(body) == 542


def test_frozen_cnsa2_wire_byte_accounting():
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "protocol-q-cnsa2-v1"
    wire = (fixture / "envelope.der").read_bytes()
    signed = _content(wire, rfc5652.id_signedData, rfc5652.SignedData())
    signature = signed["signerInfos"][0]["signature"].asOctets()
    inner = signed["encapContentInfo"]["eContent"].asOctets()
    envelope = _content(inner, rfc5083.id_ct_authEnvelopedData, rfc5083.AuthEnvelopedData())
    kem = _der(envelope["recipientInfos"][0]["ori"]["oriValue"].asOctets(), rfc9629.KEMRecipientInfo())
    ciphertext = kem["kemct"].asOctets()
    body = envelope["authEncryptedContentInfo"]["encryptedContent"].asOctets()

    assert len(signature) == 4627  # ML-DSA-87, FIPS 204 Table 2
    assert len(ciphertext) == 1568  # ML-KEM-1024, FIPS 203 Table 3
    assert len(body) == len(comparison.PAYLOAD) == 43
    assert len(wire) - len(signature) - len(ciphertext) - len(body) == 542


@pytest.mark.parametrize("size", [43, 4096, 1048576])
def test_matched_cnsa2_wire_sizes(provider, monkeypatch, size):
    original = comparison.PAYLOAD
    public_input = (original * ((size + len(original) - 1) // len(original)))[:size]
    monkeypatch.setattr(comparison, "PAYLOAD", public_input)
    report = comparison.compare(provider, (comparison.PRIMARY, comparison.CNSA2), repeats=2)
    v1, cnsa2 = report["measurements"]
    for row in (v1, cnsa2):
        assert row["payload_bytes"] == size
        assert row["exact_recovery"] and all(row["refused"].values())
        assert row["distinct_encryptions"] == row["round_trips"] == 2
    # The larger parameter sets add exactly the FIPS size differences: 1318 B signature, 480 B ciphertext.
    assert cnsa2["signed_der_bytes"] - v1["signed_der_bytes"] in range(1798, 1798 + 16)
    print(json.dumps(report, sort_keys=True))


@pytest.mark.parametrize("size", [43, 4096, 1048576])
def test_matched_wire_sizes(provider, monkeypatch, size):
    original = comparison.PAYLOAD
    public_input = (original * ((size + len(original) - 1) // len(original)))[:size]
    monkeypatch.setattr(comparison, "PAYLOAD", public_input)
    report = comparison.compare(provider, (comparison.PRIMARY, *comparison.BASELINES), repeats=2)

    for row in report["measurements"]:
        assert row["payload_bytes"] == size
        assert row["exact_recovery"] and all(row["refused"].values())
        assert row["distinct_encryptions"] == row["round_trips"] == 2
        assert row["signed_der_bytes"] > row["encrypted_der_bytes"] > size
    print(json.dumps(report, sort_keys=True))
