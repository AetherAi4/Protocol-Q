import pytest

from protocol_q.comparison import BASELINES, PRIMARY, Provider, compare


@pytest.mark.parametrize("suite", (PRIMARY, *BASELINES), ids=lambda s: s.name)
def test_native_cms_security_controls(provider, suite):
    row, = compare(provider, [suite], repeats=2)["measurements"]
    assert row["exact_recovery"]
    assert row["round_trips"] == row["distinct_encryptions"] == 2
    assert row["signed_der_bytes"] > row["encrypted_der_bytes"] > row["payload_bytes"]
    assert row["refused"] == {
        "changed_sender_signature": True, "wrong_trusted_sender": True,
        "changed_gcm_tag_with_valid_signature": True, "wrong_recipient_key": True,
    }


def test_primary_profile_is_default(provider):
    row, = compare(provider, repeats=1)["measurements"]
    assert (row["recipient_algorithm"], row["sender_algorithm"]) == ("ML-KEM-768", "ML-DSA-65")


def test_wrong_provider_digest_before_execution(tmp_path):
    dummy = tmp_path / "public-fixture"
    dummy.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="digest mismatch"):
        Provider(dummy, "0" * 64)


@pytest.mark.parametrize("count", [0, 101])
def test_invalid_repeat_count(count):
    with pytest.raises(ValueError, match="repeats"):
        compare(None, repeats=count)
