"""Qualify the downloaded CLI wheel and sdist on the current host."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import urllib.request


JARS = {
    "bcpkix": "a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1",
    "bcprov": "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa",
    "bcutil": "af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0",
}


def pinned(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"Digest mismatch for {path.name}")


def run(args, root):
    subprocess.run(args, check=True, cwd=root)


def replay(args, root):
    wheel, = args.downloads.glob("*.whl")
    sdist, = args.downloads.glob("*.tar.gz")
    pinned(wheel, args.wheel_sha256)
    pinned(sdist, args.sdist_sha256)
    with tarfile.open(sdist) as archive:
        archive.extractall(root / "src", filter="data")
    src, = (root / "src").iterdir()
    jars = []
    for prefix, expected in JARS.items():
        artifact = prefix + "-jdk18on"
        jar = root / (artifact + "-1.87.jar")
        url = f"https://repo.maven.apache.org/maven2/org/bouncycastle/{artifact}/1.87/{jar.name}"
        with urllib.request.urlopen(url, timeout=60) as response:
            jar.write_bytes(response.read())
        pinned(jar, expected)
        jars.append(str(jar))
    run(["javac", "-cp", os.pathsep.join(jars), "-d", root, src / "tests/CmsPeer.java"], root)
    executables = []
    for name, artifact_path in (("wheel", wheel), ("sdist", sdist)):
        env = root / name
        run([sys.executable, "-m", "venv", env], root)
        scripts = env / ("Scripts" if os.name == "nt" else "bin")
        python = scripts / ("python.exe" if os.name == "nt" else "python")
        run([python, "-m", "pip", "--isolated", "install", "--no-cache-dir", "--index-url",
             "https://pypi.org/simple", artifact_path], root)
        run([python, "-m", "pip", "check"], root)
        executables.append(scripts / ("protocol-q.exe" if os.name == "nt" else "protocol-q"))
    rows = []
    wheel_cli, source_cli = executables
    for sender, recipient in ((wheel_cli, source_cli), (source_cli, wheel_cli)):
        data = subprocess.check_output(
            [sys.executable, "-I", src / "tests/qualify.py", "--sender-cli", sender, "--recipient-cli", recipient,
             "--openssl", os.environ["PROTOCOL_Q_OPENSSL"], "--sha256", os.environ["PROTOCOL_Q_OPENSSL_SHA256"],
             "--older-openssl", args.older_openssl, "--older-sha256", args.older_sha256,
             "--classpath", os.pathsep.join([str(root), *jars])], cwd=root)
        rows.append({"sender": sender.parents[1].name, "recipient": recipient.parents[1].name,
                     "result": json.loads(data)})
    return {"platform": platform.system(), "architecture": platform.machine(),
            "python": platform.python_version(), "wheel_sha256": args.wheel_sha256,
            "sdist_sha256": args.sdist_sha256, "runs": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--downloads", type=lambda path: Path(path).resolve(strict=True), required=True)
    for option in ("wheel-sha256", "sdist-sha256", "older-openssl", "older-sha256"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        receipt = replay(args, Path(tmp))
    with args.output.open("x", encoding="utf-8") as result:
        json.dump(receipt, result, indent=2)
