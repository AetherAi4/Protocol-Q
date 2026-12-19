"""Q06 migration inventory. All material is synthetic or generated during a test."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
from urllib.parse import unquote

import pytest

from protocol_q import inventory as inv, legacy_inventory as legacy

CORPUS = Path(__file__).resolve().parents[1] / "fixtures" / "inventory"
EXPECTED = json.loads((CORPUS / "expected.json").read_text())["files"]


def results(path):
    return legacy.scan(path)["runs"][0]["results"]


def location(row):
    physical = row["locations"][0]["physicalLocation"]
    return physical["artifactLocation"]["uri"], physical["region"]["startLine"]


def fingerprint(row):
    return row["partialFingerprints"]["legacyItem/v1"]


def test_classical_migration_vs_ground_truth():
    # Independently project the frozen labels, including the interim list.
    expected = Counter()
    for path, records in EXPECTED.items():
        for rec in records:
            if "key" not in rec:
                expected[path, legacy.GAP, rec["object"], None] += 1
            for aspect, rule in (("key", legacy.KEY), ("signature", legacy.SIGNATURE)):
                if aspect in rec and not rec[aspect].startswith("ml-"):
                    bucket = rec[aspect + "_bucket"] or "not determined"
                    expected[path, rule, rec[aspect], bucket] += 1
    run = legacy.scan(CORPUS)["runs"][0]
    actual = Counter()
    for row in run["results"]:
        path, line = location(row)
        assert (CORPUS / path).is_file() and line >= 1
        props = row["properties"]
        algorithm = props.get("algorithm", row["message"]["text"])
        actual[path, row["ruleId"], algorithm, props.get("bucket")] += 1
    assert actual == expected
    assert run["properties"]["summary"] == {
        "files_seen": 48, "candidates": 45, "records": 50, "distinctClassicalKeys": 24,
        "resultsByRule": {legacy.KEY: 33, legacy.SIGNATURE: 15, legacy.GAP: 7}}
    assert len(set(map(fingerprint, run["results"]))) == len(run["results"])
    assert all(row["level"] == "note" for row in run["results"])
    assert set(run["properties"]["summary"]["resultsByRule"]) == {
        rule["id"] for rule in run["tool"]["driver"]["rules"]}


def test_unknown_issuer_is_not_verified():
    known, = [row for row in results(CORPUS / "certs/p384-leaf-by-rsa2048.pem")
              if row["ruleId"] == legacy.SIGNATURE]
    assert not known["properties"]["issuerMatchVerified"]
    assert known["properties"]["algorithm"] == "rsa-pkcs1v15+sha384"
    assert known["properties"]["bucket"] == "not determined"
    together, = [row for row in results(CORPUS / "certs")
                 if location(row)[0] == "p384-leaf-by-rsa2048.pem" and row["ruleId"] == legacy.SIGNATURE]
    assert together["properties"]["issuerMatchVerified"]
    assert together["properties"]["bucket"] == "outside the NSA suites"
    assert fingerprint(together) == fingerprint(known)


def test_mixed_pq_and_classical_roles(tmp_path):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa

    now = datetime.now(timezone.utc)
    ec_key = ec.generate_private_key(ec.SECP384R1())
    pq_key = mldsa.MLDSA65PrivateKey.generate()
    for name, leaf, issuer, digest, expected in [
        ("pq-leaf", pq_key, ec_key, hashes.SHA384(), legacy.SIGNATURE),
        ("ec-leaf", ec_key, pq_key, None, legacy.KEY),
    ]:
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "hidden-subject")])
        ca = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "hidden-issuer")])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca).serial_number(87654321)
                .public_key(leaf.public_key()).not_valid_before(now).not_valid_after(now+timedelta(days=1))
                .sign(issuer, digest))
        path = tmp_path / (name + ".pem")
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        finding, = results(path)
        assert finding["ruleId"] == expected
        assert "hidden-" not in json.dumps(finding) and "87654321" not in json.dumps(finding)


def test_ssh_options_hosts_and_fields_are_not_reported(tmp_path):
    key = b" ".join((CORPUS / "ssh/id_ed25519.pub").read_bytes().split()[:2])
    (tmp_path / "authorized_keys").write_bytes(
        b'# secret-comment\n\ncommand="echo secret-command",restrict ' + key + b' secret-user\n' +
        key + b' secret-comment\nssh-rsa invalid!\n')
    (tmp_path / "known_hosts").write_bytes(
        b'@cert-authority secret-host ' + key + b'\n@revoked secret-host ' + key +
        b'\n|1|secret-hash|secret-host ' + key + b'\n')
    report = legacy.scan(tmp_path)
    text = json.dumps(report)
    assert "secret-" not in text and key.decode() not in text
    rows = report["runs"][0]["results"]
    assert [location(r) for r in rows] == [
        ("authorized_keys", 3), ("authorized_keys", 4), ("authorized_keys", 5),
        ("known_hosts", 1), ("known_hosts", 2), ("known_hosts", 3)]
    assert len(set(map(fingerprint, rows))) == 6
    assert rows[2]["ruleId"] == legacy.GAP
    assert report["runs"][0]["properties"]["summary"]["distinctClassicalKeys"] == 1


def test_reorder_duplicate_and_uri_encoding(tmp_path):
    path = tmp_path / "public #1 % café.pem"
    a = (CORPUS / "public/rsa3072.spki.pem").read_bytes().strip() + b"\n"
    b = (CORPUS / "public/ed448.spki.pem").read_bytes().strip() + b"\n"
    path.write_bytes(a+b+a)
    first, second, third = results(tmp_path)
    uri, line = location(second)
    assert uri == "public%20%231%20%25%20caf%C3%A9.pem" and unquote(uri) == path.name
    assert line == 1 + a.count(b"\n")
    assert fingerprint(first) != fingerprint(third)
    path.write_bytes(b"\n"+b+a+a)
    reordered = results(tmp_path)
    assert list(map(fingerprint, reordered)) == list(map(fingerprint, (second, first, third)))
    path.write_bytes((CORPUS / "public/rsa4096.pkcs1.pem").read_bytes())
    assert fingerprint(results(tmp_path)[0]) != fingerprint(first)


def test_gaps_and_classical_gate(tmp_path, capsys):
    shutil.copy(CORPUS / "keys/p384.encrypted-pkcs8.pem", tmp_path)
    shutil.copy(CORPUS / "certs/mldsa65-root.pem", tmp_path)
    with (tmp_path / "large.key").open("wb") as stream:
        stream.truncate(inv.MAX_BYTES + 1)
    cmd = ["inventory", str(tmp_path), "--legacy-sarif", "--fail-on", "legacy"]
    assert inv.main(cmd) == 0
    gaps = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert [row["ruleId"] for row in gaps] == [legacy.GAP, legacy.GAP]
    shutil.copy(CORPUS / "public/rsa3072.spki.pem", tmp_path)
    out = tmp_path / "new.sarif"
    cmd.extend(["--output", str(out)])
    assert inv.main(cmd) == 1
    original = out.read_bytes()
    assert json.loads(original)["runs"][0]["properties"]["summary"]["distinctClassicalKeys"] == 1
    assert inv.main(cmd) == 2 and out.read_bytes() == original
    assert not capsys.readouterr().out
    assert {p.name for p in tmp_path.iterdir()} == {
        "p384.encrypted-pkcs8.pem", "mldsa65-root.pem", "large.key", "rsa3072.spki.pem", "new.sarif"}


def test_no_network_no_output_on_failure(tmp_path, monkeypatch, capsys):
    def refuse(*args, **kwargs):
        raise AssertionError("unexpected network operation")
    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, refuse)
    assert results(CORPUS)
    out = tmp_path / "report"
    cmd = ["inventory", str(CORPUS), "--output", str(out)]
    for invalid in (["--fail-on", "legacy"], ["--legacy-sarif", "--rules", "other"],
                    ["--legacy-sarif", "--fail-on", "outside"]):
        assert inv.main(cmd + invalid) == 2
    original = legacy._read

    def fail(path, rel):
        if rel.endswith("id_ed25519"):
            raise PermissionError("sensitive detail")
        return original(path, rel)
    monkeypatch.setattr(legacy, "_read", fail)
    assert inv.main(cmd + ["--legacy-sarif"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "sensitive detail" not in captured.err and not out.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink and FIFO controls")
def test_no_links_or_special_files(tmp_path):
    root = tmp_path / "scan"
    root.mkdir()
    (root / "linked.pem").symlink_to(CORPUS / "public/rsa3072.spki.pem")
    (root / "dir").symlink_to(CORPUS, target_is_directory=True)
    os.mkfifo(root / "pipe.key")
    assert not results(root)
    assert inv.main(["inventory", str(root / "linked.pem"), "--legacy-sarif"]) == 2


def test_schema_and_determinism(tmp_path):
    schema = os.environ.get("PROTOCOL_Q_SARIF_SCHEMA")
    if not schema:
        pytest.skip("Set PROTOCOL_Q_SARIF_SCHEMA to a local copy of SARIF 2.1.0")
    jsonschema = pytest.importorskip("jsonschema")
    report = legacy.scan(CORPUS)
    jsonschema.validate(report, json.loads(Path(schema).read_text()))
    assert legacy.scan(shutil.copytree(CORPUS, tmp_path / "copy")) == report
    assert report["runs"][0]["properties"]["rules"]["sha256"] == hashlib.sha256(
        inv.PACKAGE_RULES.read_bytes()).hexdigest()


def test_protected_headers_only(tmp_path, monkeypatch):
    from protocol_q import custody, keys

    def refuse(*args, **kwargs):
        raise AssertionError("attempted to unlock a protected record")
    monkeypatch.setattr(custody, "_dpapi", refuse)
    monkeypatch.setattr(keys, "_unlock", refuse)
    for index, prefix in enumerate((custody._MAGIC, keys._MAGIC)):
        (tmp_path / str(index)).write_bytes(prefix + b"hidden-test-marker")
    rows = results(tmp_path)
    assert len(rows) == 2 and all(r["ruleId"] == legacy.GAP for r in rows)
    assert "hidden-test-marker" not in json.dumps(rows)


def test_staging_failure_leaves_no_report(tmp_path, monkeypatch, capsys):
    def refuse(*args):
        raise OSError("storage unavailable")
    monkeypatch.setattr(os, "link", refuse)
    target = tmp_path / "new.sarif"
    assert inv.main(["inventory", str(CORPUS / "public"), "--legacy-sarif", "--output", str(target)]) == 2
    assert not list(tmp_path.iterdir()) and not capsys.readouterr().out
