"""Opt-in classical key and signature migration inventory. No network or key export."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from urllib.parse import quote_from_bytes
import warnings

from . import inventory as inv

KEYS = frozenset(("rsa", "dsa", "dh", "ec", "ed25519", "ed448", "x25519", "x448"))
SIGNATURES = frozenset(("rsa-pkcs1v15", "rsa-pss", "dsa", "ecdsa", "ed25519", "ed448"))
KEY = "PQLEGACY-KEY"
SIGNATURE = "PQLEGACY-SIGNATURE"
GAP = "PQLEGACY-NOT-INSPECTED"
DESCRIPTIONS = {
    KEY: ("Classical public key", "Review where this key is used and identify its rotation owner."),
    SIGNATURE: ("Classical certificate signature", "Review the issuing chain separately from the subject key."),
    GAP: ("Inspection gap", "Obtain an authorized public export or inspect the format separately."),
}
POLICY = {
    "version": "protocol-q/legacy-inventory/v1",
    "keyAlgorithms": sorted(KEYS),
    "signatureSchemes": sorted(SIGNATURES),
}
# Header recognition only. Never authenticate, unlock or infer an algorithm from these.
PROTECTED_PREFIXES = (b"Protocol-Q/password/v1\0", b"Protocol-Q/DPAPI/v1\0", b"Protocol-Q/PKCS11/v1\0")
SSH_LISTS = {"authorized_keys", "authorized_keys2", "known_hosts", "known_hosts2"}


def _ssh_fields(line):
    """Split at unquoted spaces, retaining quoted options as one field."""
    quoted = escaped = False
    start = None
    for i, char in enumerate(line):
        if not quoted and char in b" \t":
            if start is not None:
                yield line[start:i]
                start = None
            continue
        if start is None:
            start = i
        if escaped:
            escaped = False
        elif quoted and char == 92:
            escaped = True
        elif char == 34:
            quoted = not quoted
    if start is not None and not quoted:
        yield line[start:]


def _ssh_list(rel, data, hosts):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    parser = inv._FileParser(rel)
    for number, line in enumerate(data.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith(b"#"):
            continue
        fields = _ssh_fields(line)
        first = next(fields, b"")
        if hosts and first in (b"@cert-authority", b"@revoked"):
            next(fields, None)
        algorithm = next(fields, b"") if hosts or not first.startswith(inv.SSH_PUBLIC_PREFIXES) else first
        body = next(fields, b"")
        try:
            key = serialization.load_ssh_public_key(algorithm + b" " + body)
            parser.public("public-key", key, "openssh")
        except (ValueError, TypeError, OverflowError, UnsupportedAlgorithm):
            parser.status(inv.UNPARSEABLE, "openssh")
        parser.items[-1].line = number
    return parser.items


def _raise(error):
    raise error


def _files(root):
    if root.is_symlink():
        raise ValueError("Expected a regular file or directory")
    if root.is_file():
        yield root, root.name
        return
    if not root.is_dir():
        raise ValueError("Expected a regular file or directory")
    for base, dirs, names in os.walk(root, followlinks=False, onerror=_raise):
        dirs[:] = sorted(d for d in dirs if d not in inv.SKIP_DIRS and not (Path(base) / d).is_symlink())
        for name in sorted(names):
            path = Path(base) / name
            if stat.S_ISREG(path.lstat().st_mode):
                yield path, path.relative_to(root).as_posix()


def _read(path, rel):
    # Sniff and parse from the same bounded descriptor. Never silently lose a read error.
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Unexpected file type")
        head = stream.read(inv.SNIFF_BYTES)
        if head.startswith(PROTECTED_PREFIXES):
            return [inv.Item(rel, 0, "Protocol-Q protected record marker, not inspected")]
        ssh = path.name in SSH_LISTS
        if not ssh and not inv.is_candidate(path, head):
            return None
        if before.st_size > inv.MAX_BYTES:
            return [inv.Item(rel, 0, "size limit exceeded")]
        data = head + stream.read(inv.MAX_BYTES + 1 - len(head))
        after = os.fstat(stream.fileno())
        if not (len(data) == before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns
                and os.path.samestat(after, path.lstat())):
            raise ValueError("Candidate changed during scan")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        if ssh:
            return _ssh_list(rel, data, path.name.startswith("known_hosts"))
        return inv.parse_bytes(rel, data) or [inv.Item(rel, 0, "no recognized objects")]


def scan(root: Path):
    items = []
    counts = {"files_seen": 0, "candidates": 0}
    for path, rel in _files(root):
        counts["files_seen"] += 1
        parsed = _read(path, rel)
        if parsed is not None:
            counts["candidates"] += 1
            items.extend(parsed)
    rules = inv.Rules.load()
    inv.classify(items, rules)
    return render(items, counts, rules)


def render(items, counts, rules):
    results, occurrences = [], Counter()
    totals = Counter({KEY: 0, SIGNATURE: 0, GAP: 0})
    distinct = set()

    def add(item, rule, aspect, description, **fields):
        uri = quote_from_bytes(os.fsencode(item.path), "/")
        # A bundle reorder or unrelated insertion must not move a key's identity.
        identity = (uri, rule, aspect, item.obj, item.fingerprint, description)
        ordinal = occurrences[identity]
        occurrences[identity] += 1
        digest = hashlib.sha256(json.dumps([*identity, ordinal], separators=(",", ":")).encode()).hexdigest()
        props = {"aspect": aspect, "index": item.index, **fields}
        if item.fingerprint:
            props["subjectPublicKeySha256"] = item.fingerprint
        results.append({
            "ruleId": rule, "level": "note",
            "message": {"text": description},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": item.line}}}],
            "partialFingerprints": {"legacyItem/v1": digest},
            "properties": props,
        })
        totals[rule] += 1

    for item in items:
        if item.status != inv.INVENTORIED:
            add(item, GAP, "file", item.status)
            continue
        key = item.key
        if key["algorithm"] in KEYS:
            distinct.add(item.fingerprint)
            add(item, KEY, "key", f"{item.obj} public key {key['label']}",
                algorithm=key["label"], bucket=key["bucket"])
        elif key["algorithm"] not in ("ml-kem", "ml-dsa"):
            add(item, GAP, "key", "Unclassified public key algorithm")
        sig = item.signature
        if not sig:
            continue
        if sig["scheme"] in SIGNATURES:
            add(item, SIGNATURE, "signature", f"Certificate signature {sig['label']}",
                algorithm=sig["label"], bucket=sig["bucket"] or "not determined",
                issuerMatchVerified=sig.get("signer") is not None)
        elif sig["scheme"] not in ("ml-dsa", "hash-ml-dsa"):
            add(item, GAP, "signature", "Unclassified certificate signature algorithm")

    descriptors = [{
        "id": rid, "shortDescription": {"text": short},
        "help": {"text": help_text + " " + inv.FOOTER},
        "defaultConfiguration": {"level": "note"},
    } for rid, (short, help_text) in DESCRIPTIONS.items()]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "protocol-q legacy inventory", "version": inv.TOOL_VERSION,
                                "rules": descriptors}},
            "automationDetails": {"id": "protocol-q-legacy/"},
            "results": results,
            "properties": {
                "policy": POLICY,
                "policySha256": hashlib.sha256(json.dumps(
                    POLICY, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest(),
                "rules": {"version": rules.data["version"], "sha256": rules.sha256},
                "summary": {**counts, "records": len(items), "distinctClassicalKeys": len(distinct),
                            "resultsByRule": dict(totals)},
                "footer": inv.FOOTER,
            },
        }],
    }


def run(args):
    if args.rules is not None or args.fail_on not in (None, "legacy"):
        sys.stderr.write("protocol-q inventory: legacy mode uses packaged rules and optional --fail-on legacy\n")
        return 2
    try:
        if args.output is not None and os.path.lexists(args.output):
            raise FileExistsError
        report = scan(args.path)
        text = json.dumps(report, indent=2) + "\n"
        if args.output is None:
            sys.stdout.write(text)
        else:
            from .delivery import _publish
            _publish(text.encode("utf-8"), args.output)
    except (OSError, ValueError, OverflowError, RuntimeError):
        sys.stderr.write("protocol-q inventory: scan or report publication refused\n")
        return 2
    counts = report["runs"][0]["properties"]["summary"]["resultsByRule"]
    return int(bool(args.fail_on and (counts[KEY] or counts[SIGNATURE])))
