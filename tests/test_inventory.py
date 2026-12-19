"""Tests for protocol-q inventory against the committed fixture corpus."""
import base64
import hashlib
import json
import os
import re
import shutil
import socket
from collections import Counter
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from protocol_q import inventory as inv, legacy_inventory  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "fixtures" / "inventory"
EXPECTED = json.loads((CORPUS / "expected.json").read_text())
RULES = ROOT / "rules" / "cnsa.json"
BANNED = ("vulnerable", "broken", "safe", "compliant", "quantum-proof", "quantum proof")
PASSWORD = b"fixture-only-password"


def run(path=CORPUS, rules=None):
    loaded = inv.Rules.load(rules)
    items, summary = inv.scan(path)
    return inv.build_report(path, inv.classify(items, loaded), summary, loaded)


@pytest.fixture(scope="module")
def report():
    return run()


@pytest.fixture(scope="module")
def renderings(report):
    return {
        "json": json.dumps(report, indent=2),
        "table": inv.render_table(report),
        "sarif": json.dumps(inv.render_sarif(report), indent=2),
        "legacy": json.dumps(legacy_inventory.scan(CORPUS), indent=2),
    }


def as_expected(rec):
    """Project a report record onto the ground-truth vocabulary."""
    if rec["status"] != inv.INVENTORIED:
        return {"object": rec["status"]}
    out = {"object": rec["object"], "key": rec["key"]["label"], "key_bucket": rec["key"]["bucket"]}
    sig = rec.get("signature")
    if sig:
        out["signature"] = sig["label"]
        out["signature_bucket"] = sig["bucket"]
        if sig.get("note"):
            out["signature_note"] = sig["note"]
    return out


def freeze(record):
    return json.dumps(record, sort_keys=True)


# ---------------------------------------------------------------- metric

def test_corpus_matches_ground_truth(report):
    got = {}
    for rec in report["items"]:
        got.setdefault(rec["path"], []).append(as_expected(rec))
    expected = EXPECTED["files"]
    assert sorted(got) == sorted(expected), "set of inventoried files differs from ground truth"
    wrong = {}
    for path, records in expected.items():
        # Compared as multisets: a CMS SignedData certificate list is a DER SET OF and is
        # serialized in sorted order, not insertion order (PREREG amendment 1).
        if Counter(map(freeze, records)) != Counter(map(freeze, got[path])):
            wrong[path] = {"expected": records, "got": got[path]}
    total = sum(len(v) for v in expected.values())
    assert not wrong, f"{len(wrong)} file(s) misclassified out of {total} records: {json.dumps(wrong, indent=1)}"
    assert report["summary"]["candidates"] == len(expected)
    for name in EXPECTED["not_candidates"]:
        assert name not in got


def test_corpus_covers_every_supported_input_type(report):
    formats = {rec["format"] for rec in report["items"] if rec["status"] == inv.INVENTORIED}
    assert {"pem", "der", "openssh", "pkcs12", "pkcs7-pem", "pkcs7-der"} <= formats
    statuses = {rec["status"] for rec in report["items"]}
    assert {inv.ENCRYPTED, inv.JKS_STATUS, inv.UNPARSEABLE} <= statuses
    objects = {rec.get("object") for rec in report["items"]}
    assert {"certificate", "private-key", "public-key"} <= objects
    buckets = {rec["key"]["bucket"] for rec in report["items"] if rec["status"] == inv.INVENTORIED}
    assert buckets == set(json.loads(RULES.read_text())["buckets"].values())


# ---------------------------------------------------------------- rules traceability

def test_rules_entries_trace_to_primary_documents():
    rules = json.loads(RULES.read_text())
    sources = rules["sources"]
    for src in sources.values():
        assert src["url"].startswith("https://media.defense.gov/")
        assert re.fullmatch(r"[0-9a-f]{64}", src["sha256"])
        assert src["bytes"] > 0 and src["number"] and src["edition"]
    for suite in rules["suites"].values():
        for entry in suite:
            assert entry["refs"], entry["id"]
            for ref in entry["refs"]:
                assert ref["source"] in sources and isinstance(ref["page"], int) and ref["page"] >= 1
    assert set(rules["buckets"].values()) == {"in CNSA 2.0", "in CNSA 1.0 interim list", "outside the NSA suites"}


def test_packaged_rules_are_the_committed_rules():
    assert (ROOT / "protocol_q" / "cnsa.json").read_bytes() == RULES.read_bytes()


def test_rules_digest_appears_in_every_format(renderings):
    digest = hashlib.sha256(RULES.read_bytes()).hexdigest()
    for text in renderings.values():
        assert digest in text


# ---------------------------------------------------------------- private material

def _secret_strings():
    """Encodings of every private key in the corpus that a leak could take."""
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.serialization import pkcs12

    keys = []
    for path in sorted(CORPUS.rglob("*")):
        if not path.is_file() or path.name in ("expected.json", "README.md"):
            continue
        data = path.read_bytes()
        for block in re.finditer(rb"-----BEGIN ([A-Z ]*PRIVATE KEY)-----\r?\n(.*?)-----END \1-----", data, re.S):
            body = block.group(2)
            for line in body.splitlines():
                if len(line) >= 16 and b":" not in line:
                    yield line.decode()
            if b"ENCRYPTED" in block.group(0):
                continue
            loader = s.load_ssh_private_key if block.group(1) == b"OPENSSH PRIVATE KEY" else s.load_pem_private_key
            try:
                keys.append(loader(block.group(0), None))
            except TypeError:  # passphrase-protected; its base64 lines were still checked above
                continue
        if path.suffix in (".der",) and "pkcs8" in path.name:
            keys.append(s.load_der_private_key(data, None))
        if path.suffix == ".p12" and "protected" not in path.name:
            keys.append(pkcs12.load_pkcs12(data, None).key)
    assert len(keys) >= 12
    for key in keys:
        der = key.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())
        yield der.hex()
        yield base64.b64encode(der).decode()
        nums = getattr(key, "private_numbers", None)
        if nums:
            n = nums()
            for attr in ("d", "p", "q", "dmp1", "dmq1", "iqmp", "private_value", "x"):
                value = getattr(n, attr, None)
                if isinstance(value, int) and value.bit_length() > 64:
                    yield str(value)
                    yield format(value, "x")
        raw = getattr(key, "private_bytes_raw", None)
        if raw:
            try:
                secret = raw()
            except Exception:
                continue
            yield secret.hex()
            yield base64.b64encode(secret).decode().rstrip("=")


def test_no_private_key_material_in_any_report(renderings):
    secrets = [x for x in _secret_strings() if len(x) >= 16]
    assert len(secrets) > 50
    for name, text in renderings.items():
        lowered = text.lower()
        for secret in secrets:
            assert secret not in text and secret.lower() not in lowered, f"private material in {name} report"
        assert "PRIVATE KEY-----" not in text


def test_report_fields_are_limited_to_algorithm_parameters_fingerprint_dates_path(report):
    allowed = {"path", "index", "status", "object", "format", "key", "public_key_sha256",
               "signature", "not_before", "not_after"}
    for rec in report["items"]:
        assert set(rec) <= allowed
        if "public_key_sha256" in rec:
            assert re.fullmatch(r"[0-9a-f]{64}", rec["public_key_sha256"])


# ---------------------------------------------------------------- wording

def test_output_templates_avoid_verdict_words():
    source = Path(inv.__file__).read_text(encoding="utf-8").lower()
    for word in BANNED:
        assert word not in source, f"inventory.py contains {word!r}"


def test_rendered_reports_avoid_verdict_words_and_carry_footer(renderings, report):
    # File paths are the scanned tree's own names (the corpus has a "broken/" folder), not tool wording.
    paths = sorted({rec["path"] for rec in report["items"]}, key=len, reverse=True)
    for name, text in renderings.items():
        lowered = text
        for path in paths:
            lowered = lowered.replace(path, "<path>")
        lowered = lowered.lower()
        for word in BANNED:
            assert word not in lowered, f"{name} report contains {word!r}"
    for name in ("table", "json", "sarif", "legacy"):
        assert "file inventory" in renderings[name]
        assert "does not see TLS configurations, hardware security modules or cloud key services" in renderings[name]
        assert "not a finding of breakage" in renderings[name]


# ---------------------------------------------------------------- SARIF

def test_sarif_shape(report):
    sarif = inv.render_sarif(report)
    assert sarif["version"] == "2.1.0"
    run_ = sarif["runs"][0]
    rule_ids = {r["id"] for r in run_["tool"]["driver"]["rules"]}
    assert run_["results"]
    for result in run_["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] == "note"
        loc = result["locations"][0]["physicalLocation"]
        assert not loc["artifactLocation"]["uri"].startswith("/")
        assert (CORPUS / loc["artifactLocation"]["uri"]).is_file()


def test_sarif_validates_against_schema_when_available(report):
    schema_path = os.environ.get("PROTOCOL_Q_SARIF_SCHEMA")
    if not schema_path:
        pytest.skip("Set PROTOCOL_Q_SARIF_SCHEMA to a local copy of the SARIF 2.1.0 JSON schema")
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(inv.render_sarif(report), json.loads(Path(schema_path).read_text()))


# ---------------------------------------------------------------- read-only, local

def test_scan_opens_no_network_connection(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("inventory attempted a network connection")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert run()["items"]


def test_writes_only_the_report_path(tmp_path):
    tree = tmp_path / "tree"
    shutil.copytree(CORPUS, tree)
    before = {p: p.read_bytes() for p in tree.rglob("*") if p.is_file()}
    out = tree / "inventory.sarif"
    code = inv.main(["inventory", str(tree), "--sarif", "--output", str(out)])
    assert code == 0
    after = {p: p.read_bytes() for p in tree.rglob("*") if p.is_file()}
    assert set(after) - set(before) == {out}
    assert all(after[p] == data for p, data in before.items())
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in json.loads(out.read_text())["runs"][0]["results"]}
    assert "inventory.sarif" not in uris


def test_exit_codes(tmp_path, capsys):
    assert inv.main(["inventory", str(CORPUS)]) == 0
    assert inv.main(["inventory", str(CORPUS), "--fail-on", "outside"]) == 1
    only_listed = tmp_path / "listed"
    only_listed.mkdir()
    shutil.copy(CORPUS / "certs" / "mldsa87-root.pem", only_listed)
    shutil.copy(CORPUS / "certs" / "mlkem1024-leaf.pem", only_listed)
    assert inv.main(["inventory", str(only_listed), "--json", "--fail-on", "outside"]) == 0
    assert inv.main(["inventory", str(tmp_path / "missing")]) == 2
    capsys.readouterr()


def test_pem_quoted_in_source_code_is_not_a_candidate(tmp_path):
    (tmp_path / "loader.py").write_text('MARKER = "-----BEGIN CERTIFICATE-----"\n')
    (tmp_path / "notes.md").write_text("Paste the key between -----BEGIN PUBLIC KEY----- markers.\n")
    shutil.copy(CORPUS / "public" / "rsa3072.spki.pem", tmp_path / "server_key")  # no extension, starts as PEM
    items, summary = inv.scan(tmp_path)
    assert summary["candidates"] == 1
    assert [i.path for i in items] == ["server_key"]


def test_old_cryptography_is_refused(monkeypatch, capsys):
    import cryptography
    monkeypatch.setattr(cryptography, "__version__", "47.0.0")
    assert inv.main(["inventory", str(CORPUS)]) == 2
    assert "48.0 or newer" in capsys.readouterr().err
