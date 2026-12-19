"""Replay the README quickstart for two people using only the README's own command blocks.

Blocks are found by the <!-- quickstart:both|alice|bob --> marker before a ```sh fence. The only
things this script supplies are what the README tells a person to do by hand: put a report.txt in
Alice's folder, swap the .pem files, read each fingerprint from the keygen output and paste it in
place of the "<... fingerprint>" placeholder, and hand report.pq to Bob.

    python tools/quickstart_replay.py README.md --output receipt.json
    python tools/quickstart_replay.py README.md --install-from dist/x.whl   # pre-publish rehearsal

It also counts commands per person under the PREREG.md rule and fails above the floor of 5.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FLOOR = 5
BLOCK = re.compile(r"<!-- quickstart:(both|alice|bob) -->\s*```sh\n(.*?)```", re.S)
WINDOWS = os.name == "nt"


GITHUB_SOURCE = '"git+https://github.com/AetherAi4/Protocol-Q"'

def blocks(readme: str):
    found = {"alice": [], "bob": []}
    for who, body in BLOCK.findall(readme):
        lines = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        for person in (("alice", "bob") if who == "both" else (who,)):
            found[person].append(lines)
    return found


def run_lines(lines, cwd, env):
    """Run one person's commands in one shell, so venv activation carries through."""
    if WINDOWS:
        translated = [ln.replace(". pq/bin/activate", r"pq\Scripts\Activate.ps1") for ln in lines]
        script = "\n".join(["$ErrorActionPreference = 'Stop'", "$global:LASTEXITCODE = 0"] + [
            f"{ln}\nif ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}" for ln in translated])
        argv = ["pwsh", "-NoProfile", "-Command", script]
    else:
        argv = ["bash", "-euo", "pipefail", "-c", "\n".join(lines)]
    proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=900)
    if proc.returncode:
        raise RuntimeError(f"command failed in {cwd.name}: {proc.stderr[-1500:]}")
    return proc.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("readme", type=Path)
    parser.add_argument("--install-from", type=Path, help="Install this wheel instead of from GitHub (rehearsal only)")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    text = args.readme.read_text(encoding="utf-8")
    script = blocks(text)
    counts = {who: sum(len(b) for b in bs) for who, bs in script.items()}
    if any(c > FLOOR for c in counts.values()):
        raise SystemExit(f"Command count above the floor of {FLOOR}: {counts}")

    with tempfile.TemporaryDirectory(prefix="pq-quickstart-") as root:
        root = Path(root)
        folders = {who: root / who for who in script}
        env = {who: {**os.environ, "PROTOCOL_Q_HOME": str(root / f"{who}-home")} for who in script}
        for who, folder in folders.items():
            folder.mkdir()
            env[who].pop("VIRTUAL_ENV", None)
        if not WINDOWS:   # The README's `python` is whatever the user's PATH gives; ours is sys.executable.
            shim = root / "bin"
            shim.mkdir()
            (shim / "python").symlink_to(sys.executable)
            for e in env.values():
                e["PATH"] = f"{shim}{os.pathsep}{e['PATH']}"
        setup, rest = {}, {}
        for who, bs in script.items():
            install, keygen, *transfer = bs
            if args.install_from:
                install = [ln.replace(GITHUB_SOURCE, str(args.install_from.resolve())) for ln in install]
                if not any(str(args.install_from.resolve()) in ln for ln in install):
                    raise RuntimeError("The quickstart's install line no longer matches GITHUB_SOURCE")
            setup[who] = install + keygen
            rest[who] = [ln for b in transfer for ln in b]
        activate = next(ln for ln in setup["alice"] if "activate" in ln)

        fingerprints = {}
        for who in ("alice", "bob"):
            out = run_lines(setup[who], folders[who], env[who])
            fingerprints[who] = json.loads(out.strip().splitlines()[-1])["fingerprint"]
        # By hand, per the README: swap .pem files and read fingerprints aloud.
        shutil.copy(folders["alice"] / "alice.pem", folders["bob"])
        shutil.copy(folders["bob"] / "bob.pem", folders["alice"])
        report = os.urandom(2048) + b"\nquickstart replay\n"
        (folders["alice"] / "report.txt").write_bytes(report)

        def paste(lines, who):
            other = "bob" if who == "alice" else "alice"
            return [activate] + [ln.replace(f"<{other}'s fingerprint>", fingerprints[other]) for ln in lines]
        sealed = json.loads(run_lines(paste(rest["alice"], "alice"), folders["alice"], env["alice"]).strip())
        shutil.copy(folders["alice"] / "report.pq", folders["bob"])
        opened = json.loads(run_lines(paste(rest["bob"], "bob"), folders["bob"], env["bob"]).strip())
        recovered = (folders["bob"] / "report.txt").read_bytes()
        if recovered != report:
            raise SystemExit("Recovered bytes differ")
        receipt = {
            "readme_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "platform": platform.platform(), "python": platform.python_version(),
            "install_source": str(args.install_from.name) if args.install_from else GITHUB_SOURCE,
            "commands_per_person": counts, "floor": FLOOR,
            "seal_backend": sealed["backend"], "open_backend": opened["backend"],
            "exact_recovery": True, "payload_sha256": hashlib.sha256(report).hexdigest(),
        }
    print(json.dumps(receipt, indent=2))
    if args.output:
        args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
