"""Stage the pinned SDK preview for transfer. Never invoke a publishing command."""
import argparse
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen
import zipfile

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename

HERE = Path(__file__).resolve().parent
SOURCE = "28b53b1e2bf7ed7e23577b38f1f59c54e122a576"
TESTS = ("sdk", "custody", "private_acl", "keys", "signatures", "history", "legacy_inventory", "operator_auth")
NUGET = "Aether.ProtocolQ.0.2.0-preview.1.nupkg"


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def dependencies(dest, cache):
    lock = json.loads((HERE / "wheels.json").read_bytes())
    for name, entry in lock.items():
        if cache:
            raw = (cache / name).read_bytes()
        else:
            with urlopen(entry["url"], timeout=90) as response:
                raw = response.read()
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError(f"wheel digest mismatch for {name}")
        (dest / name).write_bytes(raw)


def sbom(dest, target):
    windows = target == "win32"
    environment = dict(sys_platform=target, platform_system="Windows" if windows else "Linux",
                       platform_machine="AMD64" if windows else "x86_64", extra="")
    components, graph, versions = [], {}, {}
    for path in sorted(dest.glob("*.whl"), key=lambda item: item.name):
        name, version, _, tags = parse_wheel_filename(path.name)
        if not any(t.platform == "any" or (t.platform == "win_amd64" if windows
                                           else t.platform.startswith("manylinux")) for t in tags):
            continue
        if name == "colorama" and not windows:
            continue
        if name in versions:
            raise ValueError("ambiguous wheel")
        versions[name] = version
        with zipfile.ZipFile(path) as wheel:
            metadata, = [n for n in wheel.namelist() if n.endswith(".dist-info/METADATA")]
            info = BytesParser().parsebytes(wheel.read(metadata))
        requirements = map(Requirement, info.get_all("Requires-Dist", []))
        graph[name] = [r for r in requirements if not r.marker or r.marker.evaluate(environment)]
        components.append(component(path, name, str(version), "pypi"))
    for requirements in graph.values():
        for req in requirements:
            if versions[canonicalize_name(req.name)] not in req.specifier:
                raise ValueError(f"unmet dependency {req}")
    components.append(component(dest / NUGET, "Aether.ProtocolQ", "0.2.0-preview.1", "nuget"))
    graph["Aether.ProtocolQ"] = []
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"properties": [{"name": "protocol-q:source", "value": SOURCE},
                                        {"name": "protocol-q:target", "value": target + "-x64-cp312"}]},
            "components": components,
            "dependencies": [{"ref": name, "dependsOn": sorted(canonicalize_name(r.name) for r in reqs)}
                             for name, reqs in graph.items()]}


def component(path, name, version, kind):
    return {"type": "library", "bom-ref": name, "name": name, "version": version,
            "purl": f"pkg:{kind}/{name}@{version}",
            "properties": [{"name": "protocol-q:artifact", "value": path.name}],
            "hashes": [{"alg": "SHA-256", "content": digest(path)}]}


def archive(output, *paths):
    subprocess.run(["git", "archive", "--format=zip", "-o", output, SOURCE, *paths],
                   cwd=HERE.parents[1], env=dict(os.environ, TZ="UTC"), check=True)


def build(root, dest):
    archive(root / "source.zip", "protocol_q", "LICENSES", "pyproject.toml", "README.md", "dotnet")
    with zipfile.ZipFile(root / "source.zip") as z:
        z.extractall(root)
    env = dict(os.environ, SOURCE_DATE_EPOCH="1797281912", DOTNET_CLI_TELEMETRY_OPTOUT="1",
               DOTNET_GENERATE_ASPNET_CERTIFICATE="false", DOTNET_NOLOGO="1",
               APPDATA=str(root), LOCALAPPDATA=str(root), USERPROFILE=str(root),
               NUGET_PACKAGES=str(root / "cache"), DOTNET_CLI_HOME=str(root))
    (root / "NuGet.Config").write_text("<configuration><packageSources><clear/></packageSources></configuration>")
    subprocess.run([sys.executable, "-I", "-m", "pip", "--isolated", "wheel", "--no-index",
                    "--no-deps", "--no-build-isolation", "--no-cache-dir", "-w", dest, "."],
                   cwd=root, env=env, check=True)
    subprocess.run(["dotnet", "restore", "dotnet/Aether.ProtocolQ", "--configfile", root / "NuGet.Config",
                    "-p:NuGetAudit=false", "--no-http-cache"], cwd=root, env=env, check=True)
    subprocess.run(["dotnet", "pack", "--no-restore", "dotnet/Aether.ProtocolQ", "-c", "Release", "-o", root,
                    "-p:NuGetAudit=false", "-p:UseSharedCompilation=false", f"-p:PathMap={root}=/src"],
                   cwd=root, env=env, check=True)
    archive(root / "checks.zip", "dotnet/Interop", "fixtures/detached", "fixtures/inventory",
            "tools/check_windows_custody.py", "tests/native_helpers.py", "tests/conftest.py",
            *(f"tests/test_{name}.py" for name in TESTS))
    # Normalize ZIP metadata without touching entry bytes. Only unsigned local previews.
    for filename in (NUGET, "checks.zip"):
        with zipfile.ZipFile(root / filename) as src, zipfile.ZipFile(dest / filename, "x") as out:
            if ".signature.p7s" in src.namelist():
                raise ValueError("refusing signed input")
            for name in sorted(src.namelist()):
                if not name.endswith("/"):
                    out.writestr(zipfile.ZipInfo(name), src.read(name))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--cache", type=Path, help="use only pre-fetched locked wheels")
    args = parser.parse_args()
    if sys.version_info[:2] != (3, 12) or sys.platform not in ("win32", "linux") or sys.implementation.name != "cpython":
        parser.error("build on Windows or Linux CPython 3.12")
    dest = args.destination.absolute()
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        root = Path(tmp)
        kit = root / "kit"
        kit.mkdir()
        dependencies(kit, args.cache)
        build(root, kit)
        shutil.copyfile(HERE / "exercise.py", kit / "exercise.py")
        for target in ("linux", "win32"):
            (kit / f"{target}.cdx.json").write_bytes(encode(sbom(kit, target)))
        pins = encode({"source": SOURCE, "files": {p.name: digest(p) for p in kit.iterdir()}})
        if pins != (HERE / "candidate.json").read_bytes():
            raise ValueError("build differs from pinned candidate")
        dest.mkdir()
        for path in kit.iterdir():
            shutil.copyfile(path, dest / path.name)
        print("Matched candidate", hashlib.sha256(pins).hexdigest())


if __name__ == "__main__":
    main()
