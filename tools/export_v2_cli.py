"""Stage a review-only v2 standalone CLI source tree from a Git commit."""
import argparse
from pathlib import Path
import subprocess

from export_cli import INPUTS, ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    git = ["git", "-C", str(ROOT)]
    revision = subprocess.check_output(
        [*git, "rev-parse", "--verify", "--end-of-options", args.revision + "^{commit}"], text=True
    ).strip()
    inputs = {
        **INPUTS,
        "LICENSE": "release/cli/LICENSE",
        "PROFILE.md": "release/cli/PROFILE.md",
        "README.md": "release/cli/README-v2.md",
        "PROFILE-v2.md": "PROFILE-v2.md",
        "acceptance-v2.md": "release/acceptance-v2.md",
        "tests/CmsPeerV2.java": "tests/interop/CmsPeerV2.java",
        "tests/CmsPeerV2Fixture.java": "tests/interop/CmsPeerV2Fixture.java",
        "tests/qualify_v2.py": "tests/interop/qualify_v2.py",
    }
    blobs = {
        path: subprocess.check_output([*git, "cat-file", "blob", f"{revision}:{source}"])
        for path, source in inputs.items()
    }
    project = blobs["pyproject.toml"]
    old_version = b'version = "0.1.0rc4"'
    if project.count(old_version) != 1:
        raise ValueError("Unexpected standalone base version")
    blobs["pyproject.toml"] = project.replace(old_version, b'version = "0.2.0rc1"')
    blobs["MANIFEST.in"] += (
        b"\ninclude PROFILE-v2.md acceptance-v2.md\n"
        b"include tests/CmsPeerV2.java tests/CmsPeerV2Fixture.java tests/qualify_v2.py\n"
    )
    args.destination.mkdir()
    for name, data in blobs.items():
        target = args.destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(revision)


if __name__ == "__main__":
    main()
