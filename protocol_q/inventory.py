"""protocol-q inventory: a read-only file inventory of keys and certificates.

It reports which algorithm and parameters each parseable key or certificate
uses and which NSA list in rules/cnsa.json names that algorithm. It reads files
only, opens no network connection, writes only to the report path, and never
emits private key material. Parsing uses the `cryptography` package alone.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path

TOOL = "protocol-q inventory"
TOOL_VERSION = "0.1.0"
PACKAGE_RULES = Path(__file__).with_name("cnsa.json")

KEY_EXTENSIONS = {
    ".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p8", ".pk8", ".spki", ".p12", ".pfx",
    ".jks", ".jceks", ".keystore", ".truststore", ".p7b", ".p7c", ".p7", ".cms",
}
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", ".tox"}
MAX_BYTES = 10 * 1024 * 1024
SNIFF_BYTES = 64 * 1024
PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.S)
SSH_PUBLIC_PREFIXES = (b"ssh-", b"ecdsa-sha2-", b"sk-ssh-", b"sk-ecdsa-")

ENCRYPTED = "encrypted, not inspected"
JKS_STATUS = "not inspected: JKS/JCEKS format"
UNPARSEABLE = "unparseable"
INVENTORIED = "inventoried"
NOT_DETERMINED = "signer key not in scanned set"

FOOTER = (
    "This is a file inventory. It reports which algorithm each key or certificate file uses "
    "and which NSA list names that algorithm. It does not see TLS configurations, hardware "
    "security modules or cloud key services. Being outside a list is not a finding of breakage."
)

# Certificate signature algorithm identifiers -> (scheme, hash name or None, parameter set or None).
SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": ("rsa-pkcs1v15", "md5", None),
    "1.2.840.113549.1.1.5": ("rsa-pkcs1v15", "sha1", None),
    "1.2.840.113549.1.1.14": ("rsa-pkcs1v15", "sha224", None),
    "1.2.840.113549.1.1.11": ("rsa-pkcs1v15", "sha256", None),
    "1.2.840.113549.1.1.12": ("rsa-pkcs1v15", "sha384", None),
    "1.2.840.113549.1.1.13": ("rsa-pkcs1v15", "sha512", None),
    "2.16.840.1.101.3.4.3.13": ("rsa-pkcs1v15", "sha3-224", None),
    "2.16.840.1.101.3.4.3.14": ("rsa-pkcs1v15", "sha3-256", None),
    "2.16.840.1.101.3.4.3.15": ("rsa-pkcs1v15", "sha3-384", None),
    "2.16.840.1.101.3.4.3.16": ("rsa-pkcs1v15", "sha3-512", None),
    "1.2.840.113549.1.1.10": ("rsa-pss", None, None),
    "1.2.840.10045.4.1": ("ecdsa", "sha1", None),
    "1.2.840.10045.4.3.1": ("ecdsa", "sha224", None),
    "1.2.840.10045.4.3.2": ("ecdsa", "sha256", None),
    "1.2.840.10045.4.3.3": ("ecdsa", "sha384", None),
    "1.2.840.10045.4.3.4": ("ecdsa", "sha512", None),
    "2.16.840.1.101.3.4.3.9": ("ecdsa", "sha3-224", None),
    "2.16.840.1.101.3.4.3.10": ("ecdsa", "sha3-256", None),
    "2.16.840.1.101.3.4.3.11": ("ecdsa", "sha3-384", None),
    "2.16.840.1.101.3.4.3.12": ("ecdsa", "sha3-512", None),
    "1.2.840.10040.4.3": ("dsa", "sha1", None),
    "2.16.840.1.101.3.4.3.2": ("dsa", "sha256", None),
    "1.3.101.112": ("ed25519", None, None),
    "1.3.101.113": ("ed448", None, None),
    "2.16.840.1.101.3.4.3.17": ("ml-dsa", None, "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ml-dsa", None, "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ml-dsa", None, "ML-DSA-87"),
    "2.16.840.1.101.3.4.3.32": ("hash-ml-dsa", "sha512", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.33": ("hash-ml-dsa", "sha512", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.34": ("hash-ml-dsa", "sha512", "ML-DSA-87"),
}
SCHEME_FAMILY = {"rsa-pkcs1v15": "rsa", "rsa-pss": "rsa"}


# ---------------------------------------------------------------- rules

@dataclass
class Rules:
    data: dict
    sha256: str
    path: str

    @classmethod
    def load(cls, path=None):
        path = Path(path) if path else PACKAGE_RULES
        raw = path.read_bytes()
        return cls(json.loads(raw), hashlib.sha256(raw).hexdigest(), str(path))

    @property
    def suites(self):
        # Fixed order: the newer suite is checked first.
        return [(sid, self.data["buckets"][sid], self.data["suites"][sid]) for sid in ("cnsa-2.0", "cnsa-1.0")]

    @property
    def outside(self):
        return self.data["buckets"]["outside"]

    def ref(self, rule_id):
        for _, _, entries in self.suites:
            for entry in entries:
                if entry["id"] == rule_id:
                    first = entry["refs"][0]
                    src = self.data["sources"][first["source"]]
                    return f"{src['number']} p.{first['page']}"
        return None

    def key_bucket(self, key):
        for _, bucket, entries in self.suites:
            for entry in entries:
                match = entry["match"]
                if match["kind"] == "public-key" and _key_matches(match, key):
                    return bucket, entry["id"]
        return self.outside, None

    def signature_bucket(self, sig, signer):
        """Return (bucket or None, rule id or None, note or None)."""
        results = []
        for sid, bucket, entries in self.suites:
            results.append((bucket, *_suite_signature(entries, sig, signer)))
        for bucket, status, rule in results:
            if status == "unknown":
                return None, None, NOT_DETERMINED
            if status == "yes":
                return bucket, rule, None
        return self.outside, None, None


def _key_matches(match, key):
    if match.get("algorithm") != key.get("algorithm"):
        return False
    if "min_bits" in match and key.get("bits", 0) < match["min_bits"]:
        return False
    if "curve" in match and key.get("curve") != match["curve"]:
        return False
    if "parameter_set" in match and key.get("parameter_set") != match["parameter_set"]:
        return False
    return True


def _suite_signature(entries, sig, signer):
    """Is this certificate signature fully inside one suite: 'yes', 'no' or 'unknown'."""
    family = SCHEME_FAMILY.get(sig["scheme"], sig["scheme"])
    hashes = {name for e in entries if e["match"]["kind"] == "hash" for name in e["match"]["names"]}
    for entry in entries:
        spec = entry.get("signature")
        if not spec or spec["scheme"] != family:
            continue
        if family == "ml-dsa":
            if sig.get("parameter_set") == entry["match"]["parameter_set"]:
                return "yes", entry["id"]
            continue
        if sig.get("hash") not in hashes:
            continue
        if signer is None:
            return "unknown", None
        if _key_matches(entry["match"], signer):
            return "yes", entry["id"]
    return "no", None


# ---------------------------------------------------------------- key description

def describe_key(public_key):
    """Algorithm and public parameters only; never touches private values."""
    from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
    if isinstance(public_key, rsa.RSAPublicKey):
        return {"algorithm": "rsa", "bits": public_key.key_size, "label": f"rsa-{public_key.key_size}"}
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve = public_key.curve.name
        return {"algorithm": "ec", "curve": curve, "bits": public_key.curve.key_size, "label": f"ec-{curve}"}
    if isinstance(public_key, dsa.DSAPublicKey):
        return {"algorithm": "dsa", "bits": public_key.key_size, "label": f"dsa-{public_key.key_size}"}
    if isinstance(public_key, dh.DHPublicKey):
        return {"algorithm": "dh", "bits": public_key.key_size, "label": f"dh-{public_key.key_size}"}
    for cls, label in ((ed25519.Ed25519PublicKey, "ed25519"), (ed448.Ed448PublicKey, "ed448"),
                       (x25519.X25519PublicKey, "x25519"), (x448.X448PublicKey, "x448")):
        if isinstance(public_key, cls):
            return {"algorithm": label, "label": label}
    for module, family in (("mldsa", "ml-dsa"), ("mlkem", "ml-kem")):
        try:
            mod = __import__(f"cryptography.hazmat.primitives.asymmetric.{module}", fromlist=["_"])
        except ImportError:
            continue
        for attr in dir(mod):
            m = re.fullmatch(r"ML(DSA|KEM)(\d+)PublicKey", attr)
            if m and isinstance(public_key, getattr(mod, attr)):
                pset = f"ML-{m.group(1)}-{m.group(2)}"
                return {"algorithm": family, "parameter_set": pset, "label": pset.lower()}
    name = type(public_key).__name__
    return {"algorithm": name, "label": name}


def public_fingerprint(public_key):
    from cryptography.hazmat.primitives import serialization as s
    der = public_key.public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def describe_signature(cert):
    oid = cert.signature_algorithm_oid.dotted_string
    scheme, digest, pset = SIGNATURE_OIDS.get(oid, (f"oid-{oid}", None, None))
    if scheme == "rsa-pss":
        try:
            digest = cert.signature_hash_algorithm.name
        except Exception:
            digest = None
    sig = {"scheme": scheme, "hash": digest}
    if pset:
        sig["parameter_set"] = pset
    if scheme == "ml-dsa":
        sig["label"] = pset.lower()
    elif scheme == "hash-ml-dsa":
        sig["label"] = f"hash-{pset.lower()}+{digest}"
    else:
        sig["label"] = f"{scheme}+{digest}" if digest else scheme
    return sig


# ---------------------------------------------------------------- parsing

@dataclass
class Item:
    path: str
    index: int
    status: str
    fmt: str = ""
    obj: str = ""
    key: dict = field(default_factory=dict)
    fingerprint: str = ""
    cert: object = None  # parsed certificate, kept in memory only for issuer matching
    signature: dict = field(default_factory=dict)
    not_before: str = ""
    not_after: str = ""
    line: int = 1  # Internal location for the opt-in migration report.


class _FileParser:
    def __init__(self, rel):
        self.rel = rel
        self.items = []

    def _next(self):
        return len(self.items)

    def status(self, status, fmt=""):
        self.items.append(Item(self.rel, self._next(), status, fmt))

    def public(self, obj, public_key, fmt, cert=None):
        item = Item(self.rel, self._next(), INVENTORIED, fmt, obj, describe_key(public_key),
                    public_fingerprint(public_key), cert)
        if cert is not None:
            item.signature = describe_signature(cert)
            item.not_before = cert.not_valid_before_utc.isoformat()
            item.not_after = cert.not_valid_after_utc.isoformat()
        self.items.append(item)

    def private(self, private_key, fmt):
        # Only the public half is described; the private object is dropped here.
        self.public("private-key", private_key.public_key(), fmt)


def parse_bytes(rel, data):
    """Parse one file's bytes into inventory items."""
    p = _FileParser(rel)
    if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        p.status(JKS_STATUS, "jks")
        return p.items
    blocks = list(PEM_BLOCK.finditer(data))
    if blocks:
        line, offset = 1, 0
        for block in blocks:
            line += data.count(b"\n", offset, block.start())
            offset = block.start()
            start = len(p.items)
            _parse_pem_block(p, block.group(1).decode("ascii"), block.group(0))
            for item in p.items[start:]:
                item.line = line
        return p.items
    if data.lstrip().startswith(b"-----BEGIN"):
        p.status(UNPARSEABLE, "pem")
        return p.items
    ssh_lines = [(number, line.strip()) for number, line in enumerate(data.splitlines(), 1)
                 if line.strip().startswith(SSH_PUBLIC_PREFIXES)]
    if ssh_lines:
        from cryptography.hazmat.primitives import serialization as s
        for number, line in ssh_lines:
            try:
                p.public("public-key", s.load_ssh_public_key(line), "openssh")
            except Exception:
                p.status(UNPARSEABLE, "openssh")
            p.items[-1].line = number
        return p.items
    _parse_der(p, data)
    return p.items


def _parse_pem_block(p, label, block):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.serialization import pkcs7
    try:
        if label in ("CERTIFICATE", "X509 CERTIFICATE"):
            cert = x509.load_pem_x509_certificate(block)
            p.public("certificate", cert.public_key(), "pem", cert=cert)
        elif label == "TRUSTED CERTIFICATE":
            p.status(UNPARSEABLE, "pem")
        elif label in ("PKCS7", "CMS"):
            for cert in pkcs7.load_pem_pkcs7_certificates(block):
                p.public("certificate", cert.public_key(), "pkcs7-pem", cert=cert)
        elif label.endswith("PRIVATE KEY"):
            if "ENCRYPTED" in label or b"Proc-Type: 4,ENCRYPTED" in block:
                p.status(ENCRYPTED, "pem")
            elif label == "OPENSSH PRIVATE KEY":
                p.private(s.load_ssh_private_key(block, None), "openssh")
            else:
                p.private(s.load_pem_private_key(block, None), "pem")
        elif label.endswith("PUBLIC KEY"):
            p.public("public-key", s.load_pem_public_key(block), "pem")
        else:
            return  # CRLs, requests, parameters: not key or certificate material in scope
    except TypeError:
        p.status(ENCRYPTED, "pem")
    except Exception:
        p.status(UNPARSEABLE, "pem")


def _parse_der(p, data):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
    try:
        cert = x509.load_der_x509_certificate(data)
        p.public("certificate", cert.public_key(), "der", cert=cert)
        return
    except Exception:
        pass
    try:
        p.private(s.load_der_private_key(data, None), "der")
        return
    except TypeError:
        p.status(ENCRYPTED, "der")
        return
    except Exception:
        pass
    try:
        p.public("public-key", s.load_der_public_key(data), "der")
        return
    except Exception:
        pass
    try:
        certs = pkcs7.load_der_pkcs7_certificates(data)
        for cert in certs:
            p.public("certificate", cert.public_key(), "pkcs7-der", cert=cert)
        return
    except Exception:
        pass
    for password in (None, b""):
        try:
            bundle = pkcs12.load_pkcs12(data, password)
        except Exception:
            continue
        if bundle.key is not None:
            p.private(bundle.key, "pkcs12")
        for entry in ([bundle.cert] if bundle.cert else []) + list(bundle.additional_certs):
            p.public("certificate", entry.certificate.public_key(), "pkcs12", cert=entry.certificate)
        return
    if _looks_like_pfx(data):
        p.status(ENCRYPTED, "pkcs12")
        return
    p.status(UNPARSEABLE, "der")


def _looks_like_pfx(data):
    """PFX starts SEQUENCE { INTEGER 3, ... }. A format check only; nothing is read from it."""
    if len(data) < 8 or data[0] != 0x30:
        return False
    n = data[1]
    offset = 2 + (n & 0x7F if n & 0x80 else 0)
    return data[offset:offset + 3] == b"\x02\x01\x03"


# ---------------------------------------------------------------- walking

def is_candidate(path, head):
    """Key-file extension, or content that starts as key material.

    A PEM block quoted inside source code or prose is out of scope, so a file without a
    key-file extension counts only when it begins with the PEM, OpenSSH or JKS marker.
    """
    if path.suffix.lower() in KEY_EXTENSIONS:
        return True
    start = head.lstrip()
    if start.startswith(b"-----BEGIN ") or head[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        return True
    return start.startswith(SSH_PUBLIC_PREFIXES)


def scan(root, *, exclude=()):
    root = Path(root)
    excluded = {Path(e).resolve() for e in exclude}
    files = [root] if root.is_file() else sorted(_walk(root))
    summary = {"files_seen": 0, "candidates": 0, "skipped_too_large": 0}
    items = []
    for path in files:
        if path.resolve() in excluded:
            continue
        summary["files_seen"] += 1
        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                head = handle.read(SNIFF_BYTES)
        except OSError:
            continue
        if not is_candidate(path, head):
            continue
        summary["candidates"] += 1
        if size > MAX_BYTES:
            summary["skipped_too_large"] += 1
            continue
        with warnings.catch_warnings():
            # cryptography warns when it loads finite-field DH keys; the inventory still reports them.
            warnings.simplefilter("ignore")
            items.extend(parse_bytes(rel, path.read_bytes()))
    return items, summary


def _walk(root):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                yield path


# ---------------------------------------------------------------- classification

def classify(items, rules):
    certs = [i for i in items if i.cert is not None]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return _classify(items, certs, rules)


def _classify(items, certs, rules):
    for item in items:
        if item.status != INVENTORIED:
            continue
        item.key["bucket"], item.key["rule"] = rules.key_bucket(item.key)
        if item.cert is None:
            continue
        signer_item = _find_signer(item, certs)
        signer_key = signer_item.key if signer_item else None
        bucket, rule, note = rules.signature_bucket(item.signature, signer_key)
        item.signature.update(bucket=bucket, rule=rule)
        if signer_item is item:
            item.signature["signer"] = "self"
        elif signer_item is not None:
            item.signature["signer"] = {"path": signer_item.path, "index": signer_item.index,
                                        "key": signer_item.key["label"]}
        else:
            item.signature["signer"] = None
        if note and bucket is None:
            item.signature["note"] = note
    return items


def _find_signer(item, certs):
    cert = item.cert
    for candidate in [item] + [c for c in certs if c is not item]:
        if candidate.cert.subject != cert.issuer:
            continue
        try:
            cert.verify_directly_issued_by(candidate.cert)
        except Exception:
            continue
        return candidate
    return None


# ---------------------------------------------------------------- reports

def _record(item, rules):
    rec = {"path": item.path, "index": item.index, "status": item.status}
    if item.status != INVENTORIED:
        return rec
    rec["object"] = item.obj
    rec["format"] = item.fmt
    rec["key"] = dict(item.key, source=rules.ref(item.key["rule"]) if item.key.get("rule") else None)
    rec["public_key_sha256"] = item.fingerprint
    if item.obj == "certificate":
        sig = dict(item.signature)
        sig["source"] = rules.ref(sig["rule"]) if sig.get("rule") else None
        rec["signature"] = sig
        rec["not_before"] = item.not_before
        rec["not_after"] = item.not_after
    return rec


def build_report(root, items, summary, rules):
    records = [_record(i, rules) for i in items]
    counts = {"keys": {}, "signatures": {}, ENCRYPTED: 0, JKS_STATUS: 0, UNPARSEABLE: 0, "signatures_not_determined": 0}
    for rec in records:
        if rec["status"] != INVENTORIED:
            counts[rec["status"]] += 1
            continue
        counts["keys"][rec["key"]["bucket"]] = counts["keys"].get(rec["key"]["bucket"], 0) + 1
        if "signature" in rec:
            b = rec["signature"]["bucket"]
            if b is None:
                counts["signatures_not_determined"] += 1
            else:
                counts["signatures"][b] = counts["signatures"].get(b, 0) + 1
    src = rules.data["sources"]
    return {
        "tool": TOOL,
        "tool_version": TOOL_VERSION,
        "root": str(root),
        "rules": {
            "version": rules.data["version"],
            "sha256": rules.sha256,
            "sources": {k: f"{v['number']} ({v['edition']})" for k, v in src.items()},
        },
        "summary": dict(summary, **counts),
        "items": records,
        "footer": FOOTER,
    }


def render_table(report):
    rows = [("PATH", "OBJECT", "KEY", "KEY LIST", "SIGNATURE", "SIGNATURE LIST")]
    for rec in report["items"]:
        where = rec["path"] + (f"#{rec['index']}" if rec["index"] else "")
        if rec["status"] != INVENTORIED:
            rows.append((where, rec["status"], "-", "-", "-", "-"))
            continue
        sig = rec.get("signature")
        sig_list = "-"
        if sig:
            sig_list = sig["bucket"] or f"not determined ({sig.get('note')})"
        rows.append((where, rec["object"], rec["key"]["label"], rec["key"]["bucket"],
                     sig["label"] if sig else "-", sig_list))
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = [f"{TOOL} {report['tool_version']}  rules {report['rules']['version']}  "
             f"sha256 {report['rules']['sha256']}"]
    lines += ["  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows]
    s = report["summary"]
    lines.append("")
    lines.append(f"Files seen {s['files_seen']}, candidates {s['candidates']}, "
                 f"unparseable {s[UNPARSEABLE]}, {ENCRYPTED} {s[ENCRYPTED]}, "
                 f"JKS/JCEKS not inspected {s[JKS_STATUS]}, too large {s['skipped_too_large']}.")
    for label, group in (("Keys", s["keys"]), ("Certificate signatures", s["signatures"])):
        lines.append(f"{label}: " + (", ".join(f"{k} {v}" for k, v in sorted(group.items())) or "none"))
    if s["signatures_not_determined"]:
        lines.append(f"Certificate signatures not determined: {s['signatures_not_determined']}")
    lines.append("")
    lines.append(FOOTER)
    return "\n".join(lines) + "\n"


SARIF_RULES = [
    ("PQINV-CNSA2", "in CNSA 2.0", "The algorithm and parameters are listed in CNSA 2.0."),
    ("PQINV-CNSA1", "in CNSA 1.0 interim list", "The algorithm and parameters are listed in CNSA 1.0, the interim list."),
    ("PQINV-OUTSIDE", "outside the NSA suites", "The algorithm or its parameters are not listed in CNSA 2.0 or CNSA 1.0."),
    ("PQINV-UNDETERMINED", "not determined", "The certificate signer key was not in the scanned set."),
    ("PQINV-NOT-INSPECTED", "not inspected", "The file is encrypted or in a keystore format this tool does not read."),
    ("PQINV-UNPARSEABLE", "unparseable", "The file looks like key material but did not parse. Nothing is inferred from it."),
]
_BUCKET_RULE = {"in CNSA 2.0": "PQINV-CNSA2", "in CNSA 1.0 interim list": "PQINV-CNSA1",
                "outside the NSA suites": "PQINV-OUTSIDE", None: "PQINV-UNDETERMINED"}


def render_sarif(report):
    results = []

    def add(rule_id, rec, text, aspect):
        results.append({
            "ruleId": rule_id,
            "level": "note",
            "message": {"text": text},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": rec["path"], "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": 1}}}],
            "partialFingerprints": {"inventoryItem/v1": f"{rec['path']}#{rec['index']}#{aspect}"},
        })

    for rec in report["items"]:
        if rec["status"] == UNPARSEABLE:
            add("PQINV-UNPARSEABLE", rec, f"{rec['path']}: {UNPARSEABLE}", "file")
            continue
        if rec["status"] != INVENTORIED:
            add("PQINV-NOT-INSPECTED", rec, f"{rec['path']}: {rec['status']}", "file")
            continue
        key = rec["key"]
        cite = f" ({key['rule']}, {key['source']})" if key.get("rule") else ""
        add(_BUCKET_RULE[key["bucket"]], rec, f"{rec['object']} public key {key['label']}: {key['bucket']}{cite}", "key")
        sig = rec.get("signature")
        if sig:
            if sig["bucket"] is None:
                text = f"certificate signature {sig['label']}: not determined ({sig.get('note')})"
            else:
                cite = f" ({sig['rule']}, {sig['source']})" if sig.get("rule") else ""
                text = f"certificate signature {sig['label']}: {sig['bucket']}{cite}"
            add(_BUCKET_RULE[sig["bucket"]], rec, text, "signature")
    driver_rules = [{
        "id": rid, "name": rid.title().replace("-", ""),
        "shortDescription": {"text": short},
        "fullDescription": {"text": full},
        "help": {"text": f"{full} {FOOTER}"},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["cryptography-inventory"]},
    } for rid, short, full in SARIF_RULES]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL, "version": TOOL_VERSION,
                "informationUri": "https://github.com/AetherAi4/Protocol-Q",
                "rules": driver_rules}},
            "automationDetails": {"id": "protocol-q-inventory/"},
            "results": results,
            "properties": {"rules": report["rules"], "summary": report["summary"], "footer": FOOTER},
        }],
    }


def has_outside(report):
    for rec in report["items"]:
        if rec["status"] != INVENTORIED:
            continue
        if rec["key"]["bucket"] == "outside the NSA suites":
            return True
        if rec.get("signature", {}).get("bucket") == "outside the NSA suites":
            return True
    return False


# ---------------------------------------------------------------- command line

def add_inventory_command(commands):
    cmd = commands.add_parser(
        "inventory",
        help="List keys and certificates under a path and the NSA list each algorithm is on",
        description="Read-only file inventory. " + FOOTER)
    cmd.add_argument("path", type=Path)
    fmt = cmd.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="Machine-readable report")
    fmt.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 for GitHub code scanning")
    fmt.add_argument("--legacy-sarif", action="store_true",
                     help="SARIF migration inventory of classical keys, signatures and inspection gaps")
    cmd.add_argument("--output", type=Path, help="Write the report here instead of standard output")
    cmd.add_argument("--fail-on", choices=["outside", "legacy"],
                     help="Exit 1 for outside-suite records, or legacy matches with --legacy-sarif")
    cmd.add_argument("--rules", type=Path, help="Rules file (default: the copy shipped in the package)")
    return cmd


MIN_CRYPTOGRAPHY = (48, 0)


def _cryptography_ready():
    try:
        import cryptography
    except ImportError:
        return "the cryptography package is not installed (pip install 'aether-protocol-q[inventory]')"
    version = tuple(int(x) for x in re.findall(r"\d+", cryptography.__version__)[:2])
    if version < MIN_CRYPTOGRAPHY:
        # Older releases cannot load ML-KEM or ML-DSA keys, which would then be miscounted as unparseable.
        return f"cryptography {cryptography.__version__} is too old; 48.0 or newer reads ML-KEM and ML-DSA keys"
    return None


def run_inventory(args):
    problem = _cryptography_ready()
    if problem:
        sys.stderr.write(f"protocol-q inventory: {problem}\n")
        return 2
    if getattr(args, "legacy_sarif", False):
        from .legacy_inventory import run
        return run(args)
    if args.fail_on == "legacy":
        sys.stderr.write("protocol-q inventory: --fail-on legacy requires --legacy-sarif\n")
        return 2
    if not args.path.exists():
        sys.stderr.write(f"protocol-q inventory: {args.path} does not exist\n")
        return 2
    rules = Rules.load(args.rules)
    items, summary = scan(args.path, exclude=[args.output] if args.output else ())
    report = build_report(args.path, classify(items, rules), summary, rules)
    if args.sarif:
        text = json.dumps(render_sarif(report), indent=2) + "\n"
    elif args.json:
        text = json.dumps(report, indent=2) + "\n"
    else:
        text = render_table(report)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 1 if args.fail_on == "outside" and has_outside(report) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="protocol-q")
    add_inventory_command(parser.add_subparsers(dest="command", required=True))
    return run_inventory(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
