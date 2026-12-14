"""Check the contents of two rehearsal reports. Operator and isolation review is manual."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DLL = "e6d027dd285e3f8fdf35d046a2fad060f60c63e2e24d36c12341659f65d79292"


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def require(condition):
    if not condition:
        raise ValueError("unexpected rehearsal evidence")


def check(raw, target):
    require(len(raw) <= 65536 and target in ("linux", "win32"))
    data = json.loads(raw, object_pairs_hook=unique)
    pins = (HERE / "candidate.json").read_bytes()
    require(data["source"] == json.loads(pins)["source"])
    require(data["candidate_sha256"] == hashlib.sha256(pins).hexdigest())
    require(data["replay_sha256"] == hashlib.sha256((HERE / "replay.py").read_bytes()).hexdigest())
    require(data["target"] == target and data["machine"].lower() in ("amd64", "x86_64"))
    require(data["platform"].startswith("Linux-" if target == "linux" else "Windows-"))
    require(data["dll_sha256"] == DLL and data["dotnet"].startswith("10."))
    require(data["python"].startswith("3.12.") and data["tests_passed"] == (102 if target == "linux" else 106))
    results = data["results"]
    require(results["native_openssl"] and results["warmups"] == 1 and results["samples"] == 11)
    expected = [(s, p, k) for s in ("v1", "cnsa2") for p, k in (("v1", False), ("v2", False), ("v2", True))]
    for row, (suite, profile, psk) in zip(results["rows"], expected, strict=True):
        require(row["suite"] == suite and row["layout"] == profile and row["psk"] is psk)
        for field in ("python_to_dotnet", "dotnet_to_python", "dotnet_tamper_refused"):
            require(row[field] is True)
        for trial, size in zip(row["timings"], (0, 1024, 1048576), strict=True):
            require(trial["payload_bytes"] == size)
            low, high = trial["envelope_bytes"]
            require(type(low) is int and type(high) is int and size < low <= high <= 16 * 1024**2)
            for field in ("median_seal_ns", "median_open_ns"):
                require(type(trial[field]) is int and trial[field] > 0)
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("linux", type=Path)
    parser.add_argument("windows", type=Path)
    args = parser.parse_args()
    hashes = {}
    for target, path in (("linux", args.linux), ("win32", args.windows)):
        with path.open("rb") as f:
            hashes[target] = check(f.read(65537), target)
    print(json.dumps({"report_sha256": hashes, "operator_and_isolation_review": "required"}))


if __name__ == "__main__":
    main()
