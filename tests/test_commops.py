"""Comm-ops mission keys: fixed vectors, every refusal, and a sealed hand-off between two people."""
import datetime
import json
import os
import subprocess

import pytest

from protocol_q import commops
from protocol_q.commops import MissionError, accept, briefing, from_bits, new_mission, to_bits

TARGET = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32
NOW = datetime.datetime(2026, 12, 4, 12, 0, tzinfo=datetime.timezone.utc)
FIXED = {"schema": commops.SCHEMA, "mission_id": "demo-mission-01", "target_digest": TARGET,
         "not_after": "2026-12-31T00:00:00Z", "key": "00" * 31 + "01"}
MESSAGE = bytes.fromhex("0123456789abcdef")


def test_fixed_vector_is_stable():
    # Pinned so a second implementation can check itself against this one.
    assert briefing(FIXED, 0, MESSAGE).hex() == "0123456789abcdef" + briefing(FIXED, 0, MESSAGE)[8:].hex()
    assert briefing(FIXED, 0, MESSAGE)[8:].hex() == VECTOR_CHECK
    assert accept(FIXED, 0, briefing(FIXED, 0, MESSAGE), target_digest=TARGET, now=NOW) == MESSAGE


VECTOR_CHECK = "bc93f739"


def test_every_single_bit_flip_is_refused():
    good = briefing(FIXED, 7, MESSAGE)
    for position in range(96):
        bits = to_bits(good)
        bits[position] ^= 1
        with pytest.raises(MissionError, match="check does not match"):
            accept(FIXED, 7, from_bits(bits), target_digest=TARGET, now=NOW)


@pytest.mark.parametrize("change,kwargs,match", [
    ({}, {"target_digest": OTHER}, "different target"),
    ({}, {"now": datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)}, "expired"),
    ({"mission_id": "demo-mission-02"}, {}, "check does not match"),
    ({"key": "00" * 31 + "02"}, {}, "check does not match"),
])
def test_wrong_target_time_mission_or_key_is_refused(change, kwargs, match):
    good = briefing(FIXED, 3, MESSAGE)
    options = {"target_digest": TARGET, "now": NOW, **kwargs}
    with pytest.raises(MissionError, match=match):
        accept({**FIXED, **change}, 3, good, **options)


def test_a_briefing_cannot_be_replayed_under_another_index():
    with pytest.raises(MissionError, match="check does not match"):
        accept(FIXED, 4, briefing(FIXED, 3, MESSAGE), target_digest=TARGET, now=NOW)


@pytest.mark.parametrize("bad", [
    {"mission_id": "x"}, {"target_digest": "sha256:zz"}, {"not_after": "tomorrow"},
    {"key": "AB" * 32}, {"schema": "other"}, {"extra": 1},
])
def test_malformed_mission_files_are_refused(bad):
    with pytest.raises(MissionError):
        briefing({**FIXED, **bad}, 0, MESSAGE)


def test_mission_file_is_private_and_never_overwritten(tmp_path):
    mission = new_mission("demo-mission-01", TARGET, "2026-12-31T00:00:00Z")
    path = tmp_path / "mission.json"
    commops.write_mission(mission, path)
    if os.name == "nt":
        # Windows st_mode cannot represent ACLs. Require only the process SID.
        check = """
        $ErrorActionPreference = 'Stop'
        $acl = [IO.File]::GetAccessControl($env:PQ_TEST_MISSION)
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
        if (!$acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or
            $rules[0].IdentityReference.Value -ne $sid -or
            $rules[0].AccessControlType -ne 'Allow') { exit 1 }
        """
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check],
                       env=dict(os.environ, PQ_TEST_MISSION=str(path)), timeout=30, check=True)
    else:
        assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        commops.write_mission(mission, path)
    assert commops.load_mission(path) == mission
    assert new_mission("demo-mission-01", TARGET, "2026-12-31T00:00:00Z")["key"] != mission["key"]


def test_two_people_share_a_mission_through_a_sealed_v2_envelope(tmp_path):
    """Alice makes the mission, seals it to Bob with both identities inside, Bob opens it,
    and a briefing Alice makes is accepted by Bob. Native engine, no OpenSSL needed."""
    from protocol_q.delivery import deliver_file
    from protocol_q.native import NativeBackend
    from native_helpers import Party

    alice, bob = Party(tmp_path / "a", "alice"), Party(tmp_path / "b", "bob")
    mission = new_mission("demo-mission-01", TARGET, "2026-12-31T00:00:00Z")
    clear, wire, opened = tmp_path / "mission.json", tmp_path / "mission.pq", tmp_path / "bob.json"
    commops.write_mission(mission, clear)
    pins = {"sender_sha256": alice.sign_pin, "recipient_sha256": bob.enc_pin, "profile": "v2"}
    deliver_file(NativeBackend(), "seal", clear, wire, bob.enc_cert, alice.sign_cert, alice.sign_key, **pins)
    assert mission["key"].encode() not in wire.read_bytes()
    deliver_file(NativeBackend(), "open", wire, opened, bob.enc_cert, alice.sign_cert, bob.dec_key, **pins)
    theirs = commops.load_mission(opened)
    assert accept(theirs, 0, briefing(mission, 0, MESSAGE), target_digest=TARGET, now=NOW) == MESSAGE


def test_briefing_survives_the_local_ibm_noise_model():
    """One briefing through IBM's local FakeFez model: compile, sample with its noise,
    majority-decode, and accept. Skipped without the optional Qiskit packages."""
    pytest.importorskip("qiskit_ibm_runtime")
    pytest.importorskip("qiskit_aer")
    from protocol_q.commops_ibm import send_briefing

    probe = send_briefing(briefing(FIXED, 0, MESSAGE), shots=64)
    mission = {**FIXED, "target_digest": probe["target_digest"]}
    sent = briefing(mission, 0, MESSAGE)
    result = send_briefing(sent, shots=64)
    assert result["mode"] == "local-simulation"
    assert accept(mission, 0, result["received"], target_digest=result["target_digest"], now=NOW) == MESSAGE
