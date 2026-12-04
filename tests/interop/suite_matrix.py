"""Lane 19 matrix: {suite} x {OpenSSL->OpenSSL, OpenSSL->BC, BC->OpenSSL} x {round trip + refusal controls}.

Transport level only. It needs no Atlas or Predator install, unlike qualify.py.

    javac -cp <jars> -d <peer> tests/interop/CmsPeer.java
    python tests/interop/suite_matrix.py --openssl PATH --sha256 DIGEST --classpath <peer + jars>

Without --classpath only the OpenSSL->OpenSSL column runs and the BC cells are reported as not run.
Exit status is zero only when every cell that ran passed and, with --require-all, every cell ran.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from protocol_q.comparison import CNSA2, PRIMARY, _identities  # noqa: E402
from protocol_q.delivery import ProfileMismatch, deliver_file  # noqa: E402
from protocol_q.provider import PROFILES, Provider  # noqa: E402

PAYLOAD = b"Protocol-Q Lane 19 interop matrix\n" * 7
SUITES = {"v1": PRIMARY, "cnsa2": CNSA2}


def corrupt(data):
    return data[:-1] + bytes([data[-1] ^ 1])


class Matrix:
    def __init__(self, provider, classpath, folder):
        self.p, self.classpath, self.d = provider, classpath, folder
        self.ids = {}
        for name, suite in SUITES.items():
            (folder / name).mkdir()
            signer, cert, key, recipient = _identities(provider, suite, folder / name)
            self.ids[name] = {"signer": signer, "cert": cert, "key": key, "recipient": recipient}
        self.other = {}
        for name, suite in SUITES.items():
            spare = folder / "other" / name
            spare.mkdir(parents=True)
            self.other[name] = _identities(provider, suite, spare)[2]  # An unrelated recipient key.
        self.n = 0

    def path(self, label):
        self.n += 1
        return self.d / f"{self.n:03d}-{label}"

    # Senders
    def seal_openssl(self, suite, recipient=None, signer=None, cert=None):
        peer = self.ids[suite]
        source, wire = self.path("clear"), self.path("wire")
        source.write_bytes(PAYLOAD)
        deliver_file(self.p, "seal", source, wire, recipient or peer["recipient"], cert or peer["cert"],
                     signer or peer["signer"], suite=suite)
        return wire.read_bytes()

    def seal_bc(self, suite, recipient=None, signer=None, cert=None):
        peer = self.ids[suite]
        source, wire = self.path("clear"), self.path("wire")
        source.write_bytes(PAYLOAD)
        self.java("seal", recipient or peer["recipient"], cert or peer["cert"], signer or peer["signer"],
                  source, wire, suite)
        return wire.read_bytes()

    def java(self, op, recipient, cert, key, source, output, suite):
        proc = subprocess.run(["java", "-Xmx256m", "-cp", self.classpath, "CmsPeer", op, str(recipient),
                               str(cert), str(key), str(source), str(output), suite],
                              capture_output=True, timeout=120, check=False)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode(errors="replace")[:600])

    # Receivers: return recovered bytes, or raise. Output must not exist after a refusal.
    def open_openssl(self, wire, suite_keys, min_suite=None, key=None, cert=None):
        peer = self.ids[suite_keys]
        source, output = self.path("in"), self.path("out")
        source.write_bytes(wire)
        try:
            deliver_file(self.p, "open", source, output, peer["recipient"], cert or peer["cert"],
                         key or peer["key"], min_suite=min_suite)
        finally:
            self.last_output = output
        return output.read_bytes()

    def open_bc(self, wire, suite_keys, key=None, cert=None):
        peer = self.ids[suite_keys]
        source, output = self.path("in"), self.path("out")
        source.write_bytes(wire)
        try:
            self.java("open", peer["recipient"], cert or peer["cert"], key or peer["key"], source, output,
                      suite_keys)
        finally:
            self.last_output = output
        return output.read_bytes()

    def resign_damaged_tag(self, wire, suite):
        peer = self.ids[suite]
        inner = self.p.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                            "-certfile", peer["cert"], "-noverify"], wire)
        return self.p.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap", "-outform", "DER",
                           "-signer", peer["cert"], "-inkey", peer["signer"],
                           *PROFILES[suite].signing_options], corrupt(inner))

    def refused(self, attempt):
        try:
            attempt()
        except (ProfileMismatch, RuntimeError, ValueError) as exc:
            return not self.last_output.exists(), f"{type(exc).__name__}: {str(exc)[:160]}"
        return False, "accepted"


def run(provider, classpath, folder):
    m = Matrix(provider, classpath, folder)
    seal = {"openssl": m.seal_openssl, "bc": m.seal_bc}
    receive = {"openssl": m.open_openssl, "bc": lambda w, s, min_suite=None, **kw: m.open_bc(w, s, **kw)}
    directions = (("openssl", "openssl"), ("openssl", "bc"), ("bc", "openssl"))
    cells = []
    for suite in SUITES:
        weaker = "v1"
        stronger = "cnsa2"
        for sender, receiver in directions:
            column = f"{sender}->{receiver}"
            if "bc" in (sender, receiver) and not classpath:
                cells.append({"suite": suite, "direction": column, "control": "*", "status": "not_run"})
                continue
            send, recv = seal[sender], receive[receiver]

            def cell(control, passed, detail=""):
                cells.append({"suite": suite, "direction": column, "control": control,
                              "status": "pass" if passed else "FAIL", "detail": detail})

            try:
                wire = send(suite)
                cell("round_trip", recv(wire, suite, min_suite=suite) == PAYLOAD)
            except Exception as exc:  # A failed round trip is a red cell, not a crash.
                cell("round_trip", False, f"{type(exc).__name__}: {str(exc)[:300]}")
                continue
            ok, why = m.refused(lambda: recv(corrupt(wire), suite))
            cell("changed_signature", ok, why)
            ok, why = m.refused(lambda: recv(m.resign_damaged_tag(wire, suite), suite))
            cell("resigned_damaged_gcm_tag", ok, why)
            ok, why = m.refused(lambda: recv(wire, suite, key=m.other[suite]))
            cell("wrong_recipient_key", ok, why)
            if receiver != "openssl":
                continue  # BC is a cryptographic peer here; suite policy is Protocol-Q's job.
            if suite == stronger:
                down = send(weaker)
                ok, why = m.refused(lambda: recv(down, weaker, min_suite=stronger))
                cell("downgrade_v1_with_min_cnsa2", ok, why)
            # Mixtures produced by this column's sender, opened with the keys of each half.
            v1, c2 = m.ids["v1"], m.ids["cnsa2"]
            if sender == "openssl":
                mixtures = {
                    "mixed_mlkem1024_under_mldsa65": lambda: _openssl_mix(m, c2["recipient"], "HKDF-SHA384",
                                                                          v1, None),
                    "mixed_mlkem768_under_mldsa87": lambda: _openssl_mix(m, v1["recipient"], "HKDF-SHA256",
                                                                         c2, "sha512"),
                    "cnsa2_with_hkdf_sha256": lambda: _openssl_mix(m, c2["recipient"], "HKDF-SHA256", c2, "sha512"),
                    "cnsa2_with_shake256_digest": lambda: _openssl_mix(m, c2["recipient"], "HKDF-SHA384", c2, None),
                    "v1_with_hkdf_sha384": lambda: _openssl_mix(m, v1["recipient"], "HKDF-SHA384", v1, None),
                }
            else:
                # The BC peer takes its KDF and signature from the suite argument, so a suite argument
                # that disagrees with the keys produces a mixture.
                mixtures = {
                    "mixed_mlkem1024_under_mldsa65": lambda: m.seal_bc("v1", recipient=c2["recipient"]),
                    "mixed_mlkem768_under_mldsa87": lambda: m.seal_bc("cnsa2", recipient=v1["recipient"]),
                }
            if suite != stronger:
                continue  # Mixture controls are counted once, in the cnsa2 rows.
            for control, make in mixtures.items():
                try:
                    mixed = make()
                except Exception as exc:
                    cell(control, False, f"could not build: {str(exc)[:200]}")
                    continue
                kem_keys = "cnsa2" if "mlkem1024" in control or control.startswith("cnsa2") else "v1"
                sig_cert = {"mixed_mlkem1024_under_mldsa65": v1, "mixed_mlkem768_under_mldsa87": c2}.get(
                    control, m.ids[kem_keys])["cert"]
                ok, why = m.refused(lambda: m.open_openssl(mixed, kem_keys, cert=sig_cert))
                cell(control, ok and why.startswith("ProfileMismatch"), why)
    return cells


def _openssl_mix(m, recipient, kdf, signer_ids, md):
    inner = m.p.run(["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm", "-aes256-wrap",
                     "-recip", recipient, "-recip_kdf", kdf], PAYLOAD)
    return m.p.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap", "-outform", "DER",
                    "-signer", signer_ids["cert"], "-inkey", signer_ids["signer"], *(["-md", md] if md else [])],
                   inner)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--classpath", help="Compiled CmsPeer folder and the three BC 1.87 JARs")
    parser.add_argument("--require-all", action="store_true", help="Fail if any cell did not run")
    args = parser.parse_args()
    provider = Provider(args.openssl, args.sha256)
    with tempfile.TemporaryDirectory(prefix="protocol-q-matrix-") as folder:
        cells = run(provider, args.classpath, Path(folder))
    ran = [c for c in cells if c["status"] != "not_run"]
    summary = {"provider": provider.version, "openssl_sha256": provider.sha256,
               "classpath_sha256": {Path(j).name: hashlib.sha256(Path(j).read_bytes()).hexdigest()
                                    for j in (args.classpath or "").split(os.pathsep) if Path(j).is_file()},
               "peer_source_sha256": hashlib.sha256(Path(__file__).with_name("CmsPeer.java").read_bytes()).hexdigest(),
               "passed": sum(c["status"] == "pass" for c in ran), "ran": len(ran),
               "not_run_columns": sorted({(c["suite"], c["direction"]) for c in cells if c["status"] == "not_run"}),
               "cells": cells}
    print(json.dumps(summary, indent=2))
    failed = summary["passed"] != summary["ran"] or (args.require_all and summary["not_run_columns"])
    sys.exit(1 if failed else 0)
