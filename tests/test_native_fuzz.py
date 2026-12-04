"""Malformed-input safety for NativeBackend open.

Property: for any mutated envelope, the full open path either raises a controlled refusal
(ProfileMismatch or NativeRefusal) or the input was not actually changed and the original plaintext
comes back. Any other exception, or any output at all from a changed input, is a failure.

The run is time-boxed by example count. CI uses the default; set PROTOCOL_Q_FUZZ_EXAMPLES for a
longer run.
"""
import os

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from protocol_q.delivery import ProfileMismatch, open_envelope
from protocol_q.native import NativeBackend, NativeRefusal

from native_helpers import Party

EXAMPLES = int(os.environ.get("PROTOCOL_Q_FUZZ_EXAMPLES", "300"))
NATIVE = NativeBackend()
PLAINTEXT = b"\x00\xffProtocol-Q fuzz target\x00"
OUTCOMES = {"refused": 0, "opened_unchanged": 0}


@pytest.fixture(scope="module")
def sealed(tmp_path_factory):
    root = tmp_path_factory.mktemp("fuzz")
    alice, bob = Party(root / "alice", "alice"), Party(root / "bob", "bob")
    inner = NATIVE.encrypt_cms(PLAINTEXT, bob.enc_cert)
    return NATIVE.sign_cms(inner, alice.sign_cert, alice.sign_key), alice, bob


def _mutate(data, ops):
    data = bytearray(data)
    for kind, position, value in ops:
        if not data:
            break
        i = position % len(data)
        if kind == "flip":
            data[i] ^= 1 << (value % 8)
        elif kind == "set":
            data[i] = value % 256
        elif kind == "delete":
            del data[i:i + 1 + value % 4]
        elif kind == "insert":
            data[i:i] = bytes([value % 256]) * (1 + value % 3)
        elif kind == "truncate":
            del data[i:]
        elif kind == "length":
            # Target DER length octets: bump the byte after a tag-looking byte.
            if i + 1 < len(data):
                data[i + 1] = (data[i + 1] + 1 + value % 3) % 256
    return bytes(data)


MUTATION = st.tuples(st.sampled_from(["flip", "set", "delete", "insert", "truncate", "length"]),
                     st.integers(min_value=0, max_value=1 << 20), st.integers(min_value=0, max_value=255))


@settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(ops=st.lists(MUTATION, min_size=1, max_size=4))
def test_mutated_envelopes_refuse_or_return_original(sealed, ops):
    wire, alice, bob = sealed
    mutated = _mutate(wire, ops)
    try:
        result = open_envelope(NATIVE, mutated, bob.enc_cert, alice.sign_cert, bob.dec_key)
    except (ProfileMismatch, NativeRefusal):
        OUTCOMES["refused"] += 1
        return
    assert mutated == wire, "a changed envelope produced output"
    assert result == PLAINTEXT
    OUTCOMES["opened_unchanged"] += 1


@settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(ops=st.lists(MUTATION, min_size=1, max_size=4))
def test_resigned_mutated_inner_refuses_or_returns_original(sealed, ops):
    """Mutate the AuthEnvelopedData, then sign it validly, so every mutation reaches the
    inner parser, KEM, KDF, key unwrap and AES-GCM rather than stopping at the signature."""
    wire, alice, bob = sealed
    inner = NATIVE.verify_cms(wire, alice.sign_cert)
    mutated = _mutate(inner, ops)
    resigned = NATIVE.sign_cms(mutated, alice.sign_cert, alice.sign_key)
    try:
        result = open_envelope(NATIVE, resigned, bob.enc_cert, alice.sign_cert, bob.dec_key)
    except (ProfileMismatch, NativeRefusal):
        OUTCOMES["refused"] += 1
        return
    assert mutated == inner, "a changed inner envelope produced output"
    assert result == PLAINTEXT
    OUTCOMES["opened_unchanged"] += 1


@settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(ops=st.lists(MUTATION, min_size=1, max_size=4), outer=st.booleans())
def test_native_parsers_without_profile_shield(sealed, ops, outer):
    """Call NativeBackend directly, without delivery.py's profile checks in front of it."""
    wire, alice, bob = sealed
    inner = NATIVE.verify_cms(wire, alice.sign_cert)
    original = wire if outer else inner
    mutated = _mutate(original, ops)
    try:
        if outer:
            result, expected = NATIVE.verify_cms(mutated, alice.sign_cert), inner
        else:
            result, expected = NATIVE.decrypt_cms(mutated, bob.enc_cert, bob.dec_key), PLAINTEXT
    except NativeRefusal:
        OUTCOMES["refused"] += 1
        return
    assert mutated == original, "a changed envelope produced output"
    assert result == expected
    OUTCOMES["opened_unchanged"] += 1


def test_report_outcomes():
    print(f"\nfuzz outcomes ({EXAMPLES} examples requested): {OUTCOMES}")
