"""Build and qualify an unshipped v2 wheel and sdist without the network."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from replay_cli_release import JARS, pinned


ROOT = Path(__file__).resolve().parents[1]
ECJ_SHA256 = "ac0ba5876eaf7ebb47749a0d1be179c51f194b9dd0b875d1c09e1b530f5a2db5"
WHEELHOUSE = {
    "pyasn1-0.6.5-py3-none-any.whl": "4017b0fce125096b8573b39c989fdb1a4b19cf761e683398184550fea0e66587",
    "pyasn1_alt_modules-0.4.10-py3-none-any.whl": "7bd3ff93bcf575fb66e69f4828df5d6d9586fdde4f77d7a991a0d52bc3709cf9",
    "setuptools-70.2.0-py3-none-any.whl": "b8b8060bb426838fbe942479c90296ce976249451118ef566a5a0b7d8b78fb05",
    "wheel-0.47.0-py3-none-any.whl": "212281cab4dff978f6cedd499cd893e1f620791ca6ff7107cf270781e587eced",
    "packaging-26.2-py3-none-any.whl": "5fc45236b9446107ff2415ce77c807cee2862cb6fac22b8a73826d0693b0980e",
}


def run(command, cwd, env=None):
    return subprocess.check_output(command, cwd=cwd, env=env, text=True)


def replay(args, root):
    source = root / "source"
    revision = run([sys.executable, ROOT / "tools/export_v2_cli.py", args.revision, source], root).strip()
    epoch = run(["git", "-C", ROOT, "show", "-s", "--format=%ct", revision], root).strip()
    build_env = {**os.environ, "SOURCE_DATE_EPOCH": epoch}
    build_env.pop("PYTHONPATH", None)
    manifest = json.loads(args.provider_manifest.read_text(encoding="utf-8"))
    for name, digest in manifest["provider_files_sha256"].items():
        pinned(args.provider_root / name, digest)
    openssl = args.provider_root / manifest["executable"]
    ssl_pin = manifest["provider_files_sha256"][manifest["executable"]]
    pinned(args.older_openssl, args.older_sha256)

    wheels = []
    for name, digest in WHEELHOUSE.items():
        path = args.inputs / name
        pinned(path, digest)
        wheels.append(path)

    def environment(name):
        target = root / name
        run([sys.executable, "-I", "-m", "venv", target], root)
        executables = target / ("Scripts" if os.name == "nt" else "bin")
        python = executables / ("python.exe" if os.name == "nt" else "python")
        cli = executables / ("protocol-q.exe" if os.name == "nt" else "protocol-q")
        run([python, "-I", "-m", "pip", "--isolated", "install", "--no-cache-dir", "--no-index", "--no-deps", *wheels], root)
        return python, cli

    builder, _ = environment("build")
    args.artifacts.mkdir()
    for artifact_type in ("sdist", "wheel"):
        backend = f"import sys, setuptools.build_meta as backend; backend.build_{artifact_type}(sys.argv[1])"
        run([builder, "-I", "-c", backend, args.artifacts], source, build_env)
    wheel, = args.artifacts.glob("*.whl")
    sdist, = args.artifacts.glob("*.tar.gz")
    with zipfile.ZipFile(wheel) as archive:
        wheel_contents = sorted(archive.namelist())
    with tarfile.open(sdist) as archive:
        sdist_contents = sorted(m.name for m in archive.getmembers() if m.isfile())
    for relative in ("PROFILE-v2.md", "tests/CmsPeerV2.java", "tests/CmsPeerV2Fixture.java", "tests/qualify_v2.py"):
        if not any(name.endswith("/" + relative) for name in sdist_contents):
            raise RuntimeError(f"Missing v2 qualification input in the sdist: {relative}")

    # Run the fixture source shipped in the sdist and link only to the pinned Bouncy Castle JARs.
    with tarfile.open(sdist) as archive:
        archive.extractall(root / "extracted", filter="data")
    extracted, = (root / "extracted").iterdir()
    tests = extracted / "tests"
    jars = []
    for prefix, digest in JARS.items():
        jar = args.inputs / f"{prefix}-jdk18on-1.87.jar"
        pinned(jar, digest)
        jars.append(str(jar))
    if args.ecj:
        pinned(args.ecj, ECJ_SHA256)
        java = Path(shutil.which("java")).resolve(strict=True)
        compiler = [java, "-jar", args.ecj]
        compiler_flags = ["-1.8"]
        compiler_sha256 = ECJ_SHA256
    else:
        javac = Path(shutil.which("javac")).resolve(strict=True)
        compiler = [javac]
        compiler_flags = []
        compiler_sha256 = hashlib.sha256(javac.read_bytes()).hexdigest()
    classes = root / "classes"
    classes.mkdir()
    run([*compiler, *compiler_flags, "-proc:none", "-cp", os.pathsep.join(jars), "-d", classes,
         tests / "CmsPeer.java", tests / "CmsPeerV2.java", tests / "CmsPeerV2Fixture.java"], root)

    installs = {}
    for name, artifact in (("wheel", wheel), ("sdist", sdist)):
        python, cli = environment(name)
        run([python, "-I", "-m", "pip", "--isolated", "install", "--no-cache-dir", "--no-index", "--no-deps",
             "--no-build-isolation", artifact], root, build_env)
        run([python, "-I", "-m", "pip", "check"], root)
        smoke = run([cli, "open", "--help"], root)
        if "--profile {v1,v2}" not in smoke:
            raise RuntimeError(f"{name} install does not expose v2")
        installs[name] = python, cli

    exchanges = []
    for sender, recipient in (("wheel", "sdist"), ("sdist", "wheel")):
        print(f"Qualifying {sender} sender and {recipient} receiver", file=sys.stderr, flush=True)
        py, recipient_cli = installs[recipient]
        result = run([py, "-I", tests / "qualify_v2.py", "--sender-cli", installs[sender][1],
                      "--recipient-cli", recipient_cli, "--openssl", openssl, "--sha256", ssl_pin,
                      "--older-openssl", args.older_openssl, "--older-sha256", args.older_sha256,
                      "--classpath", os.pathsep.join([str(classes), *jars])], root)
        exchanges.append({"native_sender": sender, "native_recipient": recipient, "result": json.loads(result)})

    return {
        "revision": revision, "source_date_epoch": int(epoch), "profile": "protocol-q-v2", "provider": manifest,
        "java_compiler": run([*compiler, "-version"], root).strip(),
        "java_compiler_sha256": compiler_sha256,
        "pip": run([builder, "-I", "-m", "pip", "--version"], root).split()[1],
        "pinned_python_inputs": WHEELHOUSE,
        "artifacts": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (wheel, sdist)},
        "wheel_contents": wheel_contents, "sdist_contents": sdist_contents, "runs": exchanges,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    for name in ("inputs", "provider-root", "provider-manifest", "older-openssl"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(strict=True), required=True)
    parser.add_argument("--older-sha256", required=True)
    parser.add_argument("--ecj", type=lambda p: Path(p).resolve(strict=True),
                        help="Use the digest-pinned Eclipse 3.26 compiler with Java 8")
    for name in ("artifacts", "output"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(), required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        result = replay(options, Path(folder))
    with options.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
