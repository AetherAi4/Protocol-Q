"""Comm-ops mission keys: a keyed 96-bit briefing bound to one mission and one quantum target.

A briefing is 64 message bits followed by a 32-bit check. The check is keyed by a mission key
that two enrolled people share by sealing the mission file with Protocol-Q, so the key
exchange is post-quantum and, in the v2 layout, both identities are sealed inside.

This is a reference construction with public test vectors. A 32-bit check catches readout
noise and casual tampering: a blind forgery succeeds once in about four billion tries, which
is not the strength of a full message authentication code. Nothing here transmits a message
by quantum effects; the circuit is a classical basis-state readout on a quantum device.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import re
from pathlib import Path

SCHEMA = "protocol-q.commops-mission/v1"
MESSAGE_BITS, CHECK_BITS = 64, 32
BRIEFING_BITS = MESSAGE_BITS + CHECK_BITS
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_FIELDS = {"schema", "mission_id", "target_digest", "not_after", "key"}


class MissionError(ValueError):
    """The mission file or briefing is refused."""


def _time(text):
    try:
        if not isinstance(text, str) or not text.endswith("Z"):
            raise ValueError
        return datetime.datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError:
        raise MissionError("not_after must be a UTC time such as 2026-12-31T00:00:00Z") from None


def _validate(mission):
    if not isinstance(mission, dict) or set(mission) != _FIELDS or mission["schema"] != SCHEMA:
        raise MissionError("Not a Protocol-Q comm-ops mission file")
    if not isinstance(mission["mission_id"], str) or not _ID.fullmatch(mission["mission_id"]):
        raise MissionError("mission_id must be 3 to 64 letters, digits, dot, dash or underscore")
    if not isinstance(mission["target_digest"], str) or not _DIGEST.fullmatch(mission["target_digest"]):
        raise MissionError("target_digest must be sha256:<64 hex>")
    _time(mission["not_after"])
    if not isinstance(mission["key"], str) or not re.fullmatch(r"[0-9a-f]{64}", mission["key"]):
        raise MissionError("key must be 32 bytes of lowercase hex")
    return mission


def new_mission(mission_id: str, target_digest: str, not_after: str) -> dict:
    """A fresh mission with a random 256-bit key. Seal the file before it leaves this machine."""
    return _validate({"schema": SCHEMA, "mission_id": mission_id, "target_digest": target_digest,
                      "not_after": not_after, "key": os.urandom(32).hex()})


def write_mission(mission: dict, path: Path) -> None:
    data = json.dumps(_validate(mission), sort_keys=True, separators=(",", ":")).encode("ascii")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(data)


def load_mission(path: Path) -> dict:
    try:
        return _validate(json.loads(Path(path).read_text(encoding="ascii")))
    except (OSError, ValueError) as exc:
        if isinstance(exc, MissionError):
            raise
        raise MissionError("Mission file is unreadable") from exc


def _check(mission, index: int, message: bytes) -> bytes:
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < 2 ** 32:
        raise MissionError("index must be an integer from 0 to 2^32-1")
    if len(message) != MESSAGE_BITS // 8:
        raise MissionError("message must be exactly 8 bytes")
    material = b"\x00".join((SCHEMA.encode(), mission["mission_id"].encode(),
                             mission["target_digest"].encode(), index.to_bytes(4, "big"), message))
    return hmac.new(bytes.fromhex(mission["key"]), material, hashlib.sha256).digest()[:CHECK_BITS // 8]


def briefing(mission: dict, index: int, message: bytes) -> bytes:
    """The 12-byte briefing for message number `index`: 8 message bytes, then the 4-byte check."""
    _validate(mission)
    return bytes(message) + _check(mission, index, bytes(message))


def accept(mission: dict, index: int, received: bytes, *, target_digest: str,
           now: datetime.datetime | None = None) -> bytes:
    """Return the 8 message bytes, or refuse. The device that produced `received` must be the
    one the mission names, the mission must not have expired, and the check must match."""
    _validate(mission)
    if not hmac.compare_digest(target_digest, mission["target_digest"]):
        raise MissionError("Briefing came from a different target than the mission names")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if now > _time(mission["not_after"]):
        raise MissionError("Mission has expired")
    if len(received) != BRIEFING_BITS // 8:
        raise MissionError("A briefing is exactly 12 bytes")
    message, check = bytes(received[:8]), bytes(received[8:])
    if not hmac.compare_digest(check, _check(mission, index, message)):
        raise MissionError("Briefing check does not match")
    return message


def to_bits(data: bytes) -> list[int]:
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]


def from_bits(bits) -> bytes:
    bits = list(bits)
    if len(bits) % 8 or any(b not in (0, 1) for b in bits):
        raise MissionError("Bit string must be whole bytes of 0 and 1")
    return bytes(sum(bit << (7 - i) for i, bit in enumerate(bits[n:n + 8])) for n in range(0, len(bits), 8))
