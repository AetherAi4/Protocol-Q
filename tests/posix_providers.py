"""Stage checksum-pinned OpenSSL binaries and libraries for hosted CLI replay."""
import hashlib
import io
import os
from pathlib import Path
import platform
import shutil
import tarfile
import urllib.request
import zipfile

import zstandard


# Archive SHA-256 values from the conda-forge release metadata.
PACKAGES = {
    ("Linux", "x86_64"): (
        ("linux-64/openssl-4.1.1-h781a0a9_0.conda", "69445c8638b4934e4ab014d50883c048e941356d096fb1ef33f5e5d7adde5cda"),
        ("linux-64/openssl-3.5.4-h26f9b46_0.conda", "e807f3bad09bdf4075dbb4168619e14b0c0360bacb2e12ef18641a834c8c5549"),
    ),
    ("Darwin", "arm64"): (
        ("osx-arm64/openssl-4.1.1-hbc83236_0.conda", "d3aa1378466c6b31acbbeaada4bbe61ed6cc7ceed6f4f57d4c3ee9fb5b8189e8"),
        ("osx-arm64/openssl-3.5.4-h5503f6c_0.conda", "f0512629f9589392c2fb9733d11e753d0eab8fc7602f96e4d7f3bd95c783eb07"),
    ),
}


def stage(package, expected, directory, system, major):
    with urllib.request.urlopen("https://conda.anaconda.org/conda-forge/" + package, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Provider archive digest mismatch: {package}")
    suffix = f".{major}.dylib" if system == "Darwin" else f".so.{major}"
    wanted = {"bin/openssl", "lib/libcrypto" + suffix, "lib/libssl" + suffix}
    directory.mkdir()
    with zipfile.ZipFile(io.BytesIO(data)) as container:
        member, = [name for name in container.namelist() if name.startswith("pkg-") and name.endswith(".tar.zst")]
        with container.open(member) as compressed, zstandard.ZstdDecompressor().stream_reader(compressed) as source:
            with tarfile.open(fileobj=source, mode="r|") as archive:
                for entry in archive:
                    if entry.name in wanted and entry.isfile():
                        target = directory / entry.name
                        target.parent.mkdir(exist_ok=True)
                        with target.open("xb") as output:
                            shutil.copyfileobj(archive.extractfile(entry), output)
                        target.chmod(0o755)
                        wanted.remove(entry.name)
    if wanted:
        raise ValueError(f"Missing provider components: {sorted(wanted)}")
    executable = directory / "bin/openssl"
    return executable, hashlib.sha256(executable.read_bytes()).hexdigest()


if __name__ == "__main__":
    system = platform.system()
    packages = PACKAGES[(system, platform.machine())]
    for (name, major), (package, expected) in zip((("PROTOCOL_Q_OPENSSL", 4), ("OLDER_OPENSSL", 3)), packages):
        executable, pin = stage(package, expected, Path(os.environ["RUNNER_TEMP"]) / name, system, major)
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
            env.write(f"{name}={executable}\n{name}_SHA256={pin}\n")
