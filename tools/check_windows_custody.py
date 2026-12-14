"""Two-account DPAPI rehearsal with disposable fixtures on one Windows host."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from protocol_q import custody, identity
from protocol_q.custody import Scope


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _account():
    exe = Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe"
    result = subprocess.run([str(exe), "/user", "/fo", "csv", "/nh"],
                            check=True, capture_output=True, timeout=10)
    sid, = re.findall(rb'"(S-1-[0-9-]+)"', result.stdout)
    return _digest(sid)


def prepare(owner):
    package = {"owner": owner, "version": 1}
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for scope in Scope:
            # Distinct secrets prevent a machine copy from disclosing a user fixture.
            name = scope.name
            private, public, _ = identity.keygen(name, root)
            secret = root / (name + ".psk")
            identity.write_private(secret, os.urandom(32))
            keys, psk = root / (name + ".keys.record"), root / (name + ".psk.record")
            custody.migrate_identity(private, public, keys, scope=scope)
            custody.migrate_psk(secret, psk, scope=scope)
            package[name] = {
                "bundle": public.read_text(encoding="ascii"),
                "identity": base64.b64encode(keys.read_bytes()).decode("ascii"),
                "psk": base64.b64encode(psk.read_bytes()).decode("ascii"),
                "identity_sha256": _digest(private.read_bytes()),
                "psk_sha256": _digest(secret.read_bytes()),
            }
    return json.dumps(package, sort_keys=True).encode("ascii")


def check(data, expected, account, *, other):
    if _digest(data) != expected:
        raise ValueError("Fixture digest mismatch")
    package = json.loads(data)
    different_account = package["owner"] != account
    if package["version"] != 1 or different_account != other:
        raise ValueError("Wrong account for this phase or unsupported fixture version")
    results = {}
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for scope in Scope:
            row = package[scope.name]
            public = root / (scope.name + ".pem")
            public.write_bytes(row["bundle"].encode("ascii"))
            for kind in ("identity", "psk"):
                record = root / (scope.name + "." + kind)
                blob = base64.b64decode(row[kind], validate=True)
                record.write_bytes(blob)
                label = scope.name + "." + kind
                refuse = other and scope is Scope.CURRENT_USER
                try:
                    if kind == "identity":
                        secret = custody.recover_identity(record, _digest(blob), public, scope=scope)
                    else:
                        secret = custody.recover_psk(record, _digest(blob), scope=scope)
                except custody.DPAPIRefused:
                    if not refuse:
                        raise
                    results[label] = "dpapi-refused"
                else:
                    if refuse or _digest(secret) != row[kind + "_sha256"]:
                        raise ValueError("Unexpected recovery result for " + label)
                    results[label] = "recovered"
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "owner", "other"))
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--allow-machine-fixtures", action="store_true", required=True)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("This check requires Windows")
    account = _account()
    if args.phase == "prepare":
        data = prepare(account)
        pin = _digest(data)
        results = check(data, pin, account, other=False)
        with tempfile.TemporaryDirectory(dir=args.fixture.parent) as folder:
            stage = Path(folder) / "fixture"
            stage.write_bytes(data)
            os.link(stage, args.fixture)
    else:
        if not args.sha256:
            parser.error("Supply the SHA-256 printed by prepare")
        pin = args.sha256
        with args.fixture.open("rb") as stream:
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            parser.error("Oversized fixture")
        results = check(data, pin, account, other=args.phase == "other")
    print(json.dumps({"phase": args.phase, "sha256": pin, "results": results}, sort_keys=True))


if __name__ == "__main__":
    main()
