"""Provision the pinned Windows test build outside the checkout for CI."""
import hashlib
import io
import os
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import zstandard

URL = "https://conda.anaconda.org/conda-forge/win-64/openssl-4.1.1-hcddeb53_0.conda"
ARCHIVE = "a862eae048594707fe783c50b22b22642bdb1986559a9b4beeced6890ba4a127"
BINARIES = {
    "openssl.exe": "97e86f96435d446e35bf3d78f76cdca1cf55f89e09504cf868cecfd2f72608e7",
    "libssl-4-x64.dll": "e1d8bb68415204016f0732c1495f600facfb4ec12b305982df160673c9e6f356",
    "libcrypto-4-x64.dll": "32573425b5335201cae404263528e5b5de591c78582d5aac2ae3f7a4eb50f227",
}


def main():
    output = Path(os.environ["RUNNER_TEMP"]) / "protocol-q-native"
    output.mkdir()
    with urllib.request.urlopen(URL, timeout=60) as response:
        archive = response.read()
    if hashlib.sha256(archive).hexdigest() != ARCHIVE:
        raise ValueError("Provider download digest mismatch")
    wanted = {"Library/bin/" + name: name for name in BINARIES}
    with zipfile.ZipFile(io.BytesIO(archive)) as package:
        member, = [n for n in package.namelist() if n.startswith("pkg-") and n.endswith(".tar.zst")]
        with package.open(member) as compressed, zstandard.ZstdDecompressor().stream_reader(compressed) as src:
            with tarfile.open(fileobj=src, mode="r|") as tar:
                for entry in tar:
                    if entry.name in wanted and entry.isfile():
                        name = wanted.pop(entry.name)
                        data = tar.extractfile(entry).read()
                        if hashlib.sha256(data).hexdigest() != BINARIES[name]:
                            raise ValueError(f"Provider component mismatch: {name}")
                        (output / name).write_bytes(data)
    if wanted:
        raise ValueError("Provider archive incomplete")
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as f:
        f.write(f"PROTOCOL_Q_OPENSSL={output / 'openssl.exe'}\n")
        f.write(f"PROTOCOL_Q_OPENSSL_SHA256={BINARIES['openssl.exe']}\n")


if __name__ == "__main__":
    main()
