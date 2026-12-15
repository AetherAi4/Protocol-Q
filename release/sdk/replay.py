"""Run from a trusted checkout against an untrusted transfer directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from xml.etree import ElementTree
import zipfile

HERE = Path(__file__).resolve().parent


def snapshot(kit, dest, raw, pin):
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("candidate pin mismatch")
    candidate = json.loads(raw)
    files = candidate["files"]
    if {p.name for p in kit.iterdir()} != files.keys():
        raise ValueError("unexpected transfer inventory")
    # Execute only the bytes verified in our private copy.
    for name, digest in files.items():
        path = kit / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 32 * 1024**2:
            raise ValueError(f"invalid artifact {name}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"artifact digest mismatch for {name}")
        (dest / name).write_bytes(data)
    return candidate


def run(root, env, *args):
    result = subprocess.run(args, cwd=root, env=env, timeout=900, capture_output=True)
    if result.returncode:
        sys.stderr.buffer.write(result.stdout + result.stderr)
        raise RuntimeError(f"{Path(args[0]).name} failed with status {result.returncode}")
    return result.stdout


def environment(root):
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "PATHEXT", "DOTNET_ROOT",
                            "LANG", "LC_ALL", "PROCESSOR_ARCHITECTURE", "PROGRAMFILES", "PROGRAMFILES(X86)"}}
    for name in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR", "DOTNET_CLI_HOME",
                 "APPDATA", "LOCALAPPDATA"):
        env[name] = str(root)
    env.update(PIP_CONFIG_FILE=os.devnull, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
               NUGET_PACKAGES=str(root / "packages"), DOTNET_CLI_TELEMETRY_OPTOUT="1",
               DOTNET_GENERATE_ASPNET_CERTIFICATE="false", DOTNET_NOLOGO="1",
               DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="1", DOTNET_CLI_UI_LANGUAGE="en-US")
    return env


def install(root, env, feed):
    run(root, env, sys.executable, "-I", "-m", "venv", "venv")
    python = root / ("venv/Scripts/python.exe" if os.name == "nt" else "venv/bin/python")
    pip = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
    bom = json.loads((feed / f"{sys.platform}.cdx.json").read_bytes())
    lines = [f"{c['name']}=={c['version']} --hash=sha256:{c['hashes'][0]['content']}"
             for c in bom["components"] if c["purl"].startswith("pkg:pypi/")]
    (root / "requirements.txt").write_text("\n".join(lines), encoding="ascii")
    run(root, env, *pip, "install", "--no-index", "--no-cache-dir", "--only-binary=:all:",
        "--find-links", feed, "--require-hashes", "-r", "requirements.txt")
    run(root, env, *pip, "check")
    return python


def consumer(root, env, feed):
    config = root / "NuGet.Config"
    config.write_text('<configuration><packageSources><clear/><add key="kit" value="./feed"/>'
                      '</packageSources></configuration>', encoding="utf-8")
    project = "dotnet/Interop"
    run(root, env, "dotnet", "restore", project, "--configfile", config, "--no-http-cache",
        "-p:NuGetAudit=false")
    run(root, env, "dotnet", "build", project, "--no-restore", "-c", "Release",
        "-p:UseSharedCompilation=false", "--disable-build-servers")
    out = root / project / "bin/Release/net10.0"
    package, = feed.glob("*.nupkg")
    with zipfile.ZipFile(package) as archive:
        dll = archive.read("lib/net10.0/Aether.ProtocolQ.dll")
    if dll != (out / "Aether.ProtocolQ.dll").read_bytes():
        raise ValueError("consumer assembly mismatch")
    return out / "Interop.dll", hashlib.sha256(dll).hexdigest()


def check_tests(report, expected):
    cases = ElementTree.parse(report).findall(".//testcase")
    skipped = [case.get("name") for case in cases if case.find("skipped") is not None]
    passed = len(cases) - len(skipped)
    failed = any(c.find("error") is not None or c.find("failure") is not None for c in cases)
    if failed or skipped or passed != expected:
        raise ValueError(f"unexpected test coverage {passed}, skips {skipped}")
    return passed


def qualify(root, kit, pin):
    feed = root / "feed"
    feed.mkdir()
    candidate = snapshot(kit, feed, (HERE / "candidate.json").read_bytes(), pin)
    env = environment(root)
    python = install(root, env, feed)
    with zipfile.ZipFile(feed / "checks.zip") as archive:
        archive.extractall(root)
    adapter, dll = consumer(root, env, feed)
    selection = "not openssl and not test_schema_and_determinism"
    if os.name == "nt":
        selection += " and not test_no_plaintext_fallback and not test_no_links_or_special_files"
    else:
        selection += " and not test_windows_ and not test_process_account_owns_private_output"
        selection += " and not test_acl_failure_precedes_secret_write"
    run(root, env, python, "-m", "pytest", "-q", "-k", selection, "--junitxml=report.xml",
        "--basetemp=work", "tests")
    passed = check_tests(root / "report.xml", 110 if os.name == "nt" else 103)
    results = json.loads(run(root, env, python, "-I", feed / "exercise.py", adapter))
    return dict(source=candidate["source"], candidate_sha256=pin,
                replay_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                platform=platform.platform(), target=sys.platform, machine=platform.machine(),
                python=platform.python_version(), dotnet=run(root, env, "dotnet", "--version").decode().strip(),
                dll_sha256=dll, tests_passed=passed, selection=selection, results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    if (sys.platform not in ("linux", "win32") or platform.machine().lower() not in ("x86_64", "amd64")
            or sys.version_info[:2] != (3, 12) or sys.implementation.name != "cpython"
            or sys.maxsize <= 2**32):
        parser.error("requires x64 CPython 3.12 on Linux or Windows")
    with tempfile.TemporaryDirectory() as tmp:
        result = qualify(Path(tmp), args.kit, args.sha256)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
