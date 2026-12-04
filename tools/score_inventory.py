"""Score protocol-q inventory against the hand-written fixture ground truth.

Writes a receipt with the hill-climb metric: correct and incorrect classifications
on fixtures/inventory. Run:  python tools/score_inventory.py evidence/inventory-corpus.json
"""
import hashlib
import json
import platform
import subprocess
import sys
from collections import Counter
from pathlib import Path

import cryptography

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from protocol_q import inventory as inv  # noqa: E402


def project(rec):
    if rec["status"] != inv.INVENTORIED:
        return {"object": rec["status"]}
    out = {"object": rec["object"], "key": rec["key"]["label"], "key_bucket": rec["key"]["bucket"]}
    if "signature" in rec:
        sig = rec["signature"]
        out.update(signature=sig["label"], signature_bucket=sig["bucket"])
        if sig.get("note"):
            out["signature_note"] = sig["note"]
    return out


def main(output):
    corpus = ROOT / "fixtures" / "inventory"
    expected = json.loads((corpus / "expected.json").read_text())["files"]
    rules = inv.Rules.load(ROOT / "rules" / "cnsa.json")
    items, summary = inv.scan(corpus)
    report = inv.build_report("fixtures/inventory", inv.classify(items, rules), summary, rules)
    got = {}
    for rec in report["items"]:
        got.setdefault(rec["path"], []).append(project(rec))
    correct = wrong = 0
    mismatches = []
    for path in sorted(set(expected) | set(got)):
        want = Counter(json.dumps(r, sort_keys=True) for r in expected.get(path, []))
        have = Counter(json.dumps(r, sort_keys=True) for r in got.get(path, []))
        ok = sum((want & have).values())
        bad = max(sum(want.values()), sum(have.values())) - ok
        correct += ok
        wrong += bad
        if bad:
            mismatches.append({"path": path, "expected": expected.get(path), "got": got.get(path)})
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    receipt = {
        "label": "measured",
        "what": "protocol-q inventory classifications on the committed fixture corpus versus hand-written ground truth",
        "source_commit": commit,
        "rules": {"version": rules.data["version"], "sha256": rules.sha256},
        "ground_truth_sha256": hashlib.sha256((corpus / "expected.json").read_bytes()).hexdigest(),
        "environment": {"python": platform.python_version(), "cryptography": cryptography.__version__,
                        "platform": platform.platform()},
        "files_with_ground_truth": len(expected),
        "records_expected": sum(len(v) for v in expected.values()),
        "correct": correct,
        "misclassified": wrong,
        "mismatches": mismatches,
        "summary": report["summary"],
        "comparison": "per file, as multisets of records (PREREG amendment 1)",
    }
    Path(output).write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"{correct} correct, {wrong} misclassified")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "evidence/inventory-corpus.json"))
