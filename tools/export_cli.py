"""Stage the reviewed CLI distribution inputs from an immutable Git revision."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SHARED = (
    "PROFILE.md", "fixtures/protocol-q-v1/envelope.der",
    "fixtures/protocol-q-v1/manifest.json", "fixtures/protocol-q-v1/sender.pem",
    "protocol_q/__init__.py", "protocol_q/provider.py", "protocol_q/cli.py", "protocol_q/delivery.py",
)
INPUTS = {name: name for name in SHARED}
INPUTS.update({name: "release/cli/" + name for name in (
    "README.md", "RIGHTS.md", "pyproject.toml", "MANIFEST.in")})
INPUTS.update({
    "protocol_q/comparison.py": "release/cli/comparison.py",
    "protocol_q/__main__.py": "release/cli/module_main.py",
    "tests/qualify.py": "release/cli/qualify.py",
    "tests/CmsPeer.java": "tests/interop/CmsPeer.java",
})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    git = ["git", "-C", str(ROOT)]
    commit = subprocess.check_output([*git, "rev-parse", "--verify", "--end-of-options",
                                      args.revision + "^{commit}"], text=True).strip()
    inputs = INPUTS.copy()
    # Current development revisions name the standalone, released source tree.
    pin = "release/cli/SOURCE_COMMIT"
    if subprocess.check_output([*git, "ls-tree", "--name-only", commit, "--", pin]):
        commit = subprocess.check_output([*git, "cat-file", "blob", f"{commit}:{pin}"],
                                         text=True).strip()
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            parser.error(f"invalid RC4 source commit in {pin}")
        if subprocess.run([*git, "cat-file", "-e", f"{commit}^{{commit}}"],
                          stderr=subprocess.DEVNULL).returncode:
            parser.error("RC4 source commit unavailable; run git fetch origin tag v0.1.0rc4")
        inputs = {name: name for name in (*INPUTS, "LICENSE")}
    # The earlier owner-review layout used the shared profile and had no license file.
    else:
        release_docs = {"LICENSE": "release/cli/LICENSE", "PROFILE.md": "release/cli/PROFILE.md"}
        if subprocess.check_output([*git, "ls-tree", "--name-only", commit, "--", *release_docs.values()]):
            inputs.update(release_docs)
    blobs = {name: subprocess.check_output([*git, "cat-file", "blob", f"{commit}:{source}"])
             for name, source in inputs.items()}
    args.destination.mkdir()
    for name, data in blobs.items():
        target = args.destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(commit)


if __name__ == "__main__":
    main()
