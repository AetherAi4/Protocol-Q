"""Disposable two-host PKCS#11 rehearsal. Never initializes a token or creates token keys."""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
import warnings

from protocol_q import custody, identity, keys, token_custody as tc
from protocol_q.delivery import _publish
from protocol_q.native import NativeBackend
from protocol_q.sdk import Channel, Peer

_SCHEMA = "protocol-q/token-rehearsal/v1"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _encode(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")


def _channel(folder, sender, recipient):
    def peer(ref, name, role):
        bundle = folder / name
        bundle.write_bytes(ref.public_bundle())
        return Peer(*identity.single_cert(bundle, role, folder))

    return Channel(peer(sender, "alice.pem", "sign"), peer(recipient, "bob.pem", "decrypt"), "v2")


def prepare(token, output):
    if os.path.lexists(output):
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        a, b, p = (root / name for name in ("sender", "recipient", "psk"))
        sender = tc.TokenIdentity(a, tc.create_identity("alice", a, token, suite="cnsa2"), token)
        recipient = tc.TokenIdentity(b, tc.create_identity("bob", b, token, suite="cnsa2"), token)
        layer = tc.TokenPSK(p, tc.store_psk(keys.generate_psk(), p, token), token)
        channel = _channel(root, sender, recipient)
        payload = os.urandom(64)
        engine = NativeBackend()
        wire = channel.seal_bytes(engine, payload, sender, suite="cnsa2", psk=layer)
        if channel.open_bytes(engine, wire, recipient, min_suite="cnsa2", psk=layer) != payload:
            raise ValueError("Rehearsal readback failed")
        record = {"schema": _SCHEMA, "payload_sha256": _sha(payload)}
        for path in (a, b, p):
            record[path.name] = base64.b64encode(path.read_bytes()).decode("ascii")
        record["wire"] = base64.b64encode(wire).decode("ascii")
        raw = _encode(record)
        if len(raw) > custody._LIMIT:
            raise ValueError("Rehearsal too large")
    _publish(raw, output)
    return _sha(raw)


def verify(token, source, expected):
    raw = custody._read(source)
    if not re.fullmatch("[0-9a-fA-F]{64}", expected) or not hmac.compare_digest(_sha(raw), expected.lower()):
        raise ValueError("Wrong rehearsal digest")
    record = json.loads(raw)
    if (not isinstance(record, dict) or set(record) != {"schema", "sender", "recipient", "psk", "wire", "payload_sha256"}
            or not all(isinstance(v, str) for v in record.values())
            or record["schema"] != _SCHEMA or _encode(record) != raw
            or not re.fullmatch("[0-9a-f]{64}", record["payload_sha256"])):
        raise ValueError("Invalid rehearsal")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)

        def restore(name, cls):
            data = base64.b64decode(record[name], validate=True)
            path = root / name
            identity.write_private(path, data)
            # The independently supplied digest authenticates the entire package.
            return cls(path, _sha(data), token)

        sender = restore("sender", tc.TokenIdentity)
        recipient = restore("recipient", tc.TokenIdentity)
        layer = restore("psk", tc.TokenPSK)
        wire = base64.b64decode(record["wire"], validate=True)
        channel = _channel(root, sender, recipient)
        payload = channel.open_bytes(NativeBackend(), wire, recipient, min_suite="cnsa2", psk=layer)
        if not hmac.compare_digest(_sha(payload), record["payload_sha256"]):
            raise ValueError("Payload mismatch")
    return _sha(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "verify"))
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--expect")
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--module-sha256", required=True)
    parser.add_argument("--serial-hex", required=True)
    parser.add_argument("--id-hex", required=True)
    parser.add_argument("--software-test", action="store_true")
    args = parser.parse_args(argv)
    if (args.phase == "verify") != (args.expect is not None):
        parser.error("--expect is required only for verify")
    credential = None

    def prompt():
        nonlocal credential
        if credential is None:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                credential = getpass.getpass("Disposable token user PIN: ")
        return credential

    policy = tc.SlotPolicy.SOFTWARE_TEST if args.software_test else tc.SlotPolicy.HARDWARE
    try:
        token = tc.TokenKey(args.module, args.module_sha256, bytes.fromhex(args.serial_hex),
                            bytes.fromhex(args.id_hex), prompt, policy)
        digest = (prepare(token, args.fixture) if args.phase == "prepare" else
                  verify(token, args.fixture, args.expect))
    except (ValueError, OSError, RuntimeError):
        print("Token rehearsal refused", file=sys.stderr)
        return 2
    print(json.dumps({"phase": args.phase, "fixture_sha256": digest, "slot_policy": policy.name,
                      "module_sha256": token.module_sha256.lower(), "platform": platform.system(),
                      "python": platform.python_version(), "hardware_attested": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
