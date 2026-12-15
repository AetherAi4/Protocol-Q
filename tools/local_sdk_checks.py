"""Run the native differential tests and fixture SARIF gate outside GitHub Actions."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
SUITES = ("native", "native_interop", "native_fuzz", "delivery", "backend_matrix", "profile_suite_matrix")


def check_results(report, inventory):
    cases = ElementTree.parse(report).findall(".//testcase")
    if not cases or any(c.find(tag) is not None for c in cases for tag in ("skipped", "error", "failure")):
        raise ValueError("Matrix missing, skipped or failed")
    for suite in SUITES:
        if not any(("test_" + suite) in c.get("classname", "").split(".") for c in cases):
            raise ValueError(f"Missing suite {suite}")
    if sum(c.get("name", "").startswith("test_bouncy_castle[") for c in cases) != 2:
        raise ValueError("Missing Bouncy Castle direction")
    sarif = json.loads(inventory.read_bytes())
    findings = sarif["runs"][0]["results"]
    if sarif["version"] != "2.1.0" or not isinstance(findings, list) or not findings:
        raise ValueError("Invalid fixture inventory")
    return len(cases), len(findings)


def main():
    env = dict(os.environ, OMP_NUM_THREADS="1", PROTOCOL_Q_FUZZ_EXAMPLES="300",
               PYTHONPATH=str(ROOT), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    for variable in ("PROTOCOL_Q_OPENSSL", "PROTOCOL_Q_OPENSSL_SHA256", "BC_CLASSPATH"):
        if not env.get(variable):
            raise SystemExit(f"Missing {variable}")
    provider = Path(env["PROTOCOL_Q_OPENSSL"])
    digest = hashlib.sha256(provider.read_bytes()).hexdigest()
    if digest != env["PROTOCOL_Q_OPENSSL_SHA256"].lower():
        raise SystemExit("Provider pin mismatch")

    def run(*args):
        subprocess.run([sys.executable, "-m", *args], cwd=ROOT, env=env,
                       stdout=sys.stderr, check=True, timeout=1800)

    with tempfile.TemporaryDirectory() as temp:
        out = Path(temp)
        report, inventory = out / "tests.xml", out / "inventory.sarif"
        run("pytest", "-q", "-rs", "--basetemp", out / "work", "--junitxml", report,
            *(f"tests/test_{suite}.py" for suite in SUITES))
        run("protocol_q", "inventory", "fixtures/inventory", "--sarif", "--output", inventory)
        run("protocol_q", "inventory", "fixtures/inventory", "--output", out / "inventory.txt")
        passed, findings = check_results(report, inventory)
        result = dict(platform=platform.platform(), python=platform.python_version(),
                      provider_sha256=digest, native_passed=passed, sarif_results=findings,
                      sarif_sha256=hashlib.sha256(inventory.read_bytes()).hexdigest(),
                      source=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                      tracked_changes=bool(subprocess.check_output(
                          ["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT)),
                      fuzz_examples=300, hosted=False)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
