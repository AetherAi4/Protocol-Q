"""Q10 offline transfer and qualification gates. No network or installed SDK needed."""
import hashlib
import json
from pathlib import Path

import pytest

from release.sdk import replay


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def test_frozen_artifacts():
    here = replay.HERE
    pins = json.loads((here / "candidate.json").read_bytes())
    files = pins["files"]
    lock = json.loads((here / "wheels.json").read_bytes())
    expected = {name: item["sha256"] for name, item in lock.items()}
    for name in ("exercise.py", "linux.cdx.json", "win32.cdx.json"):
        expected[name] = sha((here / name).read_bytes())
    assert expected.items() <= files.items()
    assert set(files) - expected.keys() == {
        "checks.zip", "aether_protocol_q-0.2.0a1-py3-none-any.whl", "Aether.ProtocolQ.0.2.0-preview.1.nupkg"}
    artifacts = set()
    for platform in ("linux", "win32"):
        bom = json.loads((here / f"{platform}.cdx.json").read_bytes())
        assert bom["metadata"]["properties"][0]["value"] == pins["source"]
        refs = {c["bom-ref"] for c in bom["components"]}
        assert len(refs) == len(bom["components"])
        assert ("colorama" in refs) == (platform == "win32")
        assert refs == {d["ref"] for d in bom["dependencies"]}
        assert all(set(d["dependsOn"]) <= refs for d in bom["dependencies"])
        for c in bom["components"]:
            name = c["properties"][0]["value"]
            assert ("win_amd64" if platform == "linux" else "manylinux") not in name
            assert c["hashes"] == [{"alg": "SHA-256", "content": files[name]}]
            artifacts.add(name)
    assert artifacts == {n for n in files if n.endswith((".whl", ".nupkg"))}


@pytest.mark.parametrize("mutation", ["missing", "extra", "changed", "repinned", "directory", "link", None])
def test_transfer(tmp_path, mutation):
    kit, dest = tmp_path / "transfer", tmp_path / "private"
    kit.mkdir()
    dest.mkdir()
    path = kit / "sdk.whl"
    path.write_bytes(b"fixture")
    raw = json.dumps({"files": {path.name: sha(path.read_bytes())}}).encode()
    pin = sha(raw)
    if mutation == "missing":
        path.unlink()
    elif mutation == "extra":
        (kit / "extra").touch()
    elif mutation in ("changed", "repinned"):
        path.write_bytes(b"changed")
        if mutation == "repinned":
            raw = json.dumps({"files": {path.name: sha(path.read_bytes())}}).encode()
    elif mutation == "directory":
        path.unlink()
        path.mkdir()
    elif mutation == "link":
        source = path.rename(tmp_path / "elsewhere")
        try:
            path.symlink_to(source)
        except OSError:
            pytest.skip("host lacks symlink privileges")
    else:
        replay.snapshot(kit, dest, raw, pin)
        path.write_bytes(b"changed")
        assert (dest / path.name).read_bytes() == b"fixture"
        return
    with pytest.raises(ValueError):
        replay.snapshot(kit, dest, raw, pin)


@pytest.mark.parametrize("status", ["skipped", "failure", "error"])
def test_incomplete_coverage(tmp_path, status):
    report = tmp_path / "report.xml"
    report.write_text(f"<testsuite><testcase><{status}/></testcase></testsuite>")
    with pytest.raises(ValueError):
        replay.check_tests(report, 1)
    report.write_text("<testsuite><testcase/></testsuite>")
    with pytest.raises(ValueError):
        replay.check_tests(report, 2)
    assert replay.check_tests(report, 1) == 1


def test_reviewer_rejects_stale_and_incomplete_reports():
    from release.sdk import review

    raw = (Path(__file__).resolve().parents[1] / "evidence/sdk-linux-local.json").read_bytes()
    with pytest.raises(ValueError):
        review.check(raw, "linux")  # The historical report must stay tied to its old pins.

    # In-memory parser fixture only. Never publish it as a measurement.
    pins = (review.HERE / "candidate.json").read_bytes()
    sample = json.loads(raw)
    sample.update(source=json.loads(pins)["source"], candidate_sha256=sha(pins),
                  replay_sha256=sha((review.HERE / "replay.py").read_bytes()),
                  dll_sha256=review.DLL, tests_passed=103)
    raw = json.dumps(sample).encode()
    assert review.check(raw, "linux") == sha(raw)
    with pytest.raises(ValueError):
        review.check(raw, "win32")
    with pytest.raises(ValueError):
        review.check(b'{"target":"win32",' + raw[1:], "linux")
    for edit in (
        lambda d: d.update(candidate_sha256="0" * 64),
        lambda d: d.update(dll_sha256="0" * 64),
        lambda d: d.update(tests_passed=101),
        lambda d: d["results"]["rows"].pop(),
        lambda d: d["results"]["rows"][1].update(psk=True),
        lambda d: d["results"]["rows"][0].update(dotnet_tamper_refused=False),
        lambda d: d["results"]["rows"][0]["timings"][0].update(median_open_ns=0),
    ):
        data = json.loads(raw)
        edit(data)
        with pytest.raises(ValueError):
            review.check(json.dumps(data).encode(), "linux")


def test_local_checks_require_complete_matrix_and_findings(tmp_path):
    from tools.local_sdk_checks import SUITES, check_results

    xml, sarif = tmp_path / "tests.xml", tmp_path / "inventory.sarif"
    cases = [f'<testcase classname="tests.test_{suite}" name="example"/>' for suite in SUITES]
    cases += [f'<testcase classname="tests.test_native_interop" name="test_bouncy_castle[{i}]"/>'
              for i in range(2)]
    sarif.write_text('{"version":"2.1.0","runs":[{"results":[{}]}]}')
    for rows in (cases[:-1], cases[1:], cases + ["<testcase><skipped/></testcase>"]):
        xml.write_text("<testsuite>" + "".join(rows) + "</testsuite>")
        with pytest.raises(ValueError):
            check_results(xml, sarif)
    xml.write_text("<testsuite>" + "".join(cases) + "</testsuite>")
    assert check_results(xml, sarif) == (len(cases), 1)
    sarif.write_text('{"version":"2.1.0","runs":[{"results":[]}]}')
    with pytest.raises(ValueError):
        check_results(xml, sarif)
