"""Lane 32: run the whole Protocol-Q qualification matrix on this host and write a signed evidence file.

    python tools/qualify_lane32.py --openssl PATH --sha256 DIGEST [--bc-dir DIR] [--signing-keys DIR]

--bc-dir holds bcprov, bcpkix and bcutil jdk18on 1.87. Their SHA-256 must equal the digests in
evidence/cms-interop.json, or the script stops. Without --bc-dir every Bouncy Castle cell is
recorded as not run, which counts as not passing.

What it runs, in order: the full pytest suite; the matrix in prereg/lane32.md (suite x layout x
sealer x opener x control); the public fixed vectors; the RFC 9814 digest check. Then it writes
evidence/lane32.<os>-<arch>.json and a detached Ed25519 + ML-DSA-65 signature beside it.
Exit status 0 only when every defined cell passed.
"""
import argparse
import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import evidence_sig  # noqa: E402
from protocol_q import identity  # noqa: E402
from protocol_q.backend import AUTH_ENVELOPED, OpenSSLBackend  # noqa: E402
from protocol_q.delivery import deliver_file  # noqa: E402
from protocol_q.native import NativeBackend  # noqa: E402
from protocol_q.provider import PROFILES, SHA512, SLH_DSA_SHA2_192S, Provider  # noqa: E402
from native_helpers import Party  # noqa: E402

SUITES = ("v1", "cnsa2", "slh192")
LAYOUTS = ("v1", "v2", "v2-psk")
ACTORS = ("pq-openssl", "pq-native", "bc")
PAIRS = [(s, o) for s in ACTORS for o in ACTORS if (s, o) != ("bc", "bc")]
PAYLOAD = b"Protocol-Q Lane 32 qualification\x00\xff\n" * 9
# Digests recorded for the Bouncy Castle 1.87 distribution, evidence/cms-interop.json.
JAR_DIGESTS = {
    "bcprov-jdk18on-1.87.jar": "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa",
    "bcpkix-jdk18on-1.87.jar": "a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1",
    "bcutil-jdk18on-1.87.jar": "af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0",
}
PEER = ROOT / "tests" / "interop" / "CmsPeerSuites.java"
# A real signature over the right inner layer, made with a digest the suite does not allow.
WRONG_DIGEST = {"cnsa2": "shake256", "slh192": "sha256"}
VECTORS = ("protocol-q-slh192-v1", "protocol-q-slh192-v2", "protocol-q-psk-v2", "psk-layer-kat.json")
SHA256_OID, SHAKE256_OID = "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.12"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def controls(suite, layout, sealer, opener):
    if suite == "slh192" and "pq-native" in (sealer, opener):
        return ["refused_by_name"]
    out = ["round_trip", "changed_signature", "resigned_damaged_tag", "wrong_recipient_key"]
    if suite in WRONG_DIGEST:
        out.append("wrong_digest")
    if opener.startswith("pq") and suite in ("v1", "slh192"):
        out.append("below_floor")
    if layout == "v2-psk":
        out += ["wrong_psk", "missing_psk", "psk_on_plain"]
    return out


class Refused(Exception):
    pass


class Host:
    def __init__(self, provider, classpath, folder):
        self.provider, self.classpath, self.dir = provider, classpath, folder
        self.engines = {"pq-openssl": OpenSSLBackend(provider), "pq-native": NativeBackend()}
        identity.use_provider(provider)
        self.people = {}
        for suite in SUITES:
            self.people[suite] = {n: Party(folder / "people" / suite / n, n, "openssl", provider, suite)
                                  for n in ("alice", "bob", "mallory")}
        self.psk, self.other_psk = folder / "psk.key", folder / "other-psk.key"
        self.psk.write_bytes(secrets.token_bytes(32))
        self.other_psk.write_bytes(secrets.token_bytes(32))
        self.n = 0

    def path(self, label):
        self.n += 1
        return self.dir / "work" / f"{self.n:05d}-{label}"

    def java(self, *args):
        proc = subprocess.run(["java", "-Xmx256m", "-cp", self.classpath, "CmsPeerSuites", *map(str, args)],
                              capture_output=True, timeout=180, check=False)
        return proc.returncode, proc.stdout.decode(errors="replace"), proc.stderr.decode(errors="replace")

    def seal(self, actor, suite, layout, psk=False):
        who = self.people[suite]
        a, b = who["alice"], who["bob"]
        clear, wire = self.path("clear"), self.path("wire")
        clear.write_bytes(PAYLOAD)
        key = self.psk if psk else None
        if actor == "bc":
            pins = (a.sign_pin, b.enc_pin) if layout != "v1" else ("-", "-")
            code, _, err = self.java("seal", suite, layout, b.enc_cert, a.sign_cert, a.sign_key, clear, wire,
                                     *pins, *([key] if key else []))
            if code:
                raise RuntimeError("Bouncy Castle seal failed: " + err.strip()[:400])
        else:
            from protocol_q.psk import load
            deliver_file(self.engines[actor], "seal", clear, wire, b.enc_cert, a.sign_cert, a.sign_key,
                         sender_sha256=a.sign_pin, recipient_sha256=b.enc_pin,
                         profile="v1" if layout == "v1" else "v2", suite=suite,
                         psk=load(key) if key else None)
        return wire.read_bytes()

    def open(self, actor, suite, layout, wire, *, key=None, psk="default", min_suite=None):
        """Recovered bytes, or raise Refused. Refused also checks that no output was written."""
        who = self.people[suite]
        a, b = who["alice"], who["bob"]
        source, output = self.path("in"), self.path("out")
        source.write_bytes(wire)
        psk_file = (self.psk if layout == "v2-psk" else None) if psk == "default" else psk
        try:
            if actor == "bc":
                pins = (a.sign_pin, b.enc_pin) if layout != "v1" else ("-", "-")
                code, _, err = self.java("open", suite, layout, b.enc_cert, a.sign_cert, key or b.dec_key, source,
                                         output, *pins, *([psk_file] if psk_file else []))
                if code:
                    raise Refused(err.strip()[:300])
            else:
                from protocol_q.psk import load
                try:
                    deliver_file(self.engines[actor], "open", source, output, b.enc_cert, a.sign_cert,
                                 key or b.dec_key, sender_sha256=a.sign_pin, recipient_sha256=b.enc_pin,
                                 profile="v1" if layout == "v1" else "v2", min_suite=min_suite,
                                 psk=load(psk_file) if psk_file else None)
                except (ValueError, RuntimeError) as exc:
                    raise Refused(f"{type(exc).__name__}: {str(exc)[:300]}") from None
        except Refused:
            if output.exists():
                raise AssertionError("refused but wrote an output file")
            raise
        return output.read_bytes()

    def inner(self, suite, wire):
        a = self.people[suite]["alice"]
        return self.provider.run(["cms", "-verify", "-binary", "-inform", "DER", "-nointern",
                                  "-certfile", a.sign_cert, "-noverify"], wire)

    def resign(self, suite, layout, inner, md=None):
        a = self.people[suite]["alice"]
        options = ["-md", md] if md else list(PROFILES[suite].signing_options)
        layout_opts = ["-econtent_type", AUTH_ENVELOPED] if layout != "v1" else []
        return self.provider.run(["cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap", "-outform",
                                  "DER", "-signer", a.sign_cert, "-inkey", a.sign_key, *layout_opts, *options], inner)


def flip_last(data):
    return data[:-1] + bytes([data[-1] ^ 1])


def run_row(h, suite, layout, sealer, opener):
    cells = []

    def cell(control, ok, detail=""):
        cells.append({"suite": suite, "layout": layout, "sealer": sealer, "opener": opener, "control": control,
                      "status": "pass" if ok else "FAIL", **({"detail": detail} if detail else {})})

    def refused(attempt):
        try:
            attempt()
        except Refused as exc:
            return True, str(exc)
        except AssertionError as exc:
            return False, str(exc)
        return False, "accepted"

    wanted = controls(suite, layout, sealer, opener)
    if "bc" in (sealer, opener) and not h.classpath:
        for control in wanted:
            cell(control, False, "not run: no Bouncy Castle classpath on this host")
        return cells
    if wanted == ["refused_by_name"]:
        # Exactly the engine's own refusal: the native engine has no SLH-DSA.
        try:
            wire = h.seal(sealer, suite, layout, psk=layout == "v2-psk")
        except Exception as exc:  # noqa: BLE001 - the refusal is the expected outcome
            ok = sealer == "pq-native" and "needs --backend openssl" in str(exc)
            cell("refused_by_name", ok, f"{type(exc).__name__}: {str(exc)[:200]}")
            return cells
        if sealer == "pq-native":
            cell("refused_by_name", False, "native engine sealed slh192")
            return cells
        ok, why = refused(lambda: h.open(opener, suite, layout, wire))
        cell("refused_by_name", ok and "needs --backend openssl" in why, why)
        return cells

    try:
        wire = h.seal(sealer, suite, layout, psk=layout == "v2-psk")
        got = h.open(opener, suite, layout, wire)
        cell("round_trip", got == PAYLOAD, "" if got == PAYLOAD else "recovered bytes differ")
    except Exception as exc:  # noqa: BLE001 - a failed round trip is a red cell, and its row stops
        cell("round_trip", False, f"{type(exc).__name__}: {str(exc)[:400]}")
        for control in wanted[1:]:
            cell(control, False, "not run: round trip failed")
        return cells
    for control in wanted[1:]:
        try:
            if control == "changed_signature":
                ok, why = refused(lambda: h.open(opener, suite, layout, flip_last(wire)))
            elif control == "resigned_damaged_tag":
                bad = h.resign(suite, layout, flip_last(h.inner(suite, wire)))
                ok, why = refused(lambda: h.open(opener, suite, layout, bad))
            elif control == "wrong_recipient_key":
                ok, why = refused(lambda: h.open(opener, suite, layout, wire,
                                                 key=h.people[suite]["mallory"].dec_key))
            elif control == "wrong_digest":
                bad = h.resign(suite, layout, h.inner(suite, wire), md=WRONG_DIGEST[suite])
                ok, why = refused(lambda: h.open(opener, suite, layout, bad))
            elif control == "below_floor":
                ok, why = refused(lambda: h.open(opener, suite, layout, wire, min_suite="cnsa2"))
            elif control == "wrong_psk":
                ok, why = refused(lambda: h.open(opener, suite, layout, wire, psk=h.other_psk))
            elif control == "missing_psk":
                ok, why = refused(lambda: h.open(opener, suite, layout, wire, psk=None))
            elif control == "psk_on_plain":
                plain = h.seal(sealer, suite, "v2")
                ok, why = refused(lambda: h.open(opener, suite, layout, plain, psk=h.psk))
            cell(control, ok, why)
        except Exception as exc:  # noqa: BLE001
            cell(control, False, f"could not build the control: {type(exc).__name__}: {str(exc)[:300]}")
    return cells


def run_matrix(h):
    cells = []
    for suite in SUITES:
        for layout in LAYOUTS:
            for sealer, opener in PAIRS:
                cells += run_row(h, suite, layout, sealer, opener)
    return cells


# ---------------------------------------------------------------- fixed vectors and RFC 9814

def vector_checks(h):
    """Every public fixed vector opened by every opener that can, plus the key-layer known answers."""
    from protocol_q.psk import unwrap
    checks = []
    sources = [ROOT / "fixtures" / n for n in VECTORS]
    for folder in sources:
        manifest = json.loads((folder / "manifest.json" if folder.is_dir() else folder).read_text(encoding="utf-8"))
        if manifest.get("kind") == "psk-layer-kat":
            for case in manifest["cases"]:
                args = [case[k] for k in ("key", "salt", "nonce", "sender_pin", "recipient_pin", "plaintext")]
                py_ok = unwrap(bytes.fromhex(case["key"]), bytes.fromhex(case["layer"]),
                               bytes.fromhex(case["sender_pin"]), bytes.fromhex(case["recipient_pin"])).hex() \
                    == case["plaintext"]
                checks.append({"vector": f"{folder.name}/{case['name']}", "opener": "pq", "status":
                               "pass" if py_ok else "FAIL"})
                if h.classpath:
                    code, out, err = h.java("psk-kat", *args)
                    ok = code == 0 and out.strip() == case["layer"]
                    checks.append({"vector": f"{folder.name}/{case['name']}", "opener": "bc", "status":
                                   "pass" if ok else "FAIL", **({} if ok else {"detail": (err or out)[:300]})})
            continue
        files = {k: folder / v for k, v in manifest["files"].items()}
        for name, path in files.items():
            if sha256(path.read_bytes()) != manifest["sha256"][name]:
                checks.append({"vector": folder.name, "opener": "files", "status": "FAIL",
                               "detail": f"{name} digest differs from manifest"})
        layout, suite = manifest["layout"], manifest["suite"]
        openers = ["pq-openssl"] + (["pq-native"] if suite != "slh192" else []) + (["bc"] if h.classpath else [])
        for opener in openers:
            out = h.path("vector-out")
            try:
                if opener == "bc":
                    pins = (manifest["sender_pin"], manifest["recipient_pin"]) if layout != "v1" else ("-", "-")
                    code, _, err = h.java("open", suite, layout, files["recipient_cert"], files["sender_cert"],
                                          files["recipient_key"], files["envelope"], out, *pins,
                                          *([files["psk"]] if "psk" in files else []))
                    if code:
                        raise RuntimeError(err)
                else:
                    from protocol_q.psk import load
                    deliver_file(h.engines[opener], "open", files["envelope"], out, files["recipient_cert"],
                                 files["sender_cert"], files["recipient_key"], sender_sha256=manifest["sender_pin"],
                                 recipient_sha256=manifest["recipient_pin"],
                                 profile="v1" if layout == "v1" else "v2", min_suite=suite,
                                 psk=load(files["psk"]) if "psk" in files else None)
                ok = sha256(out.read_bytes()) == manifest["payload_sha256"]
                checks.append({"vector": folder.name, "opener": opener, "status": "pass" if ok else "FAIL"})
            except Exception as exc:  # noqa: BLE001
                checks.append({"vector": folder.name, "opener": opener, "status": "FAIL",
                               "detail": f"{type(exc).__name__}: {str(exc)[:300]}"})
    return checks


def digest_oid(wire):
    from pyasn1.codec.der import decoder
    from pyasn1_alt_modules import rfc5652
    ci, _ = decoder.decode(wire, asn1Spec=rfc5652.ContentInfo())
    signed, _ = decoder.decode(ci["content"].asOctets(), asn1Spec=rfc5652.SignedData())
    return str(signed["signerInfos"][0]["digestAlgorithm"]["algorithm"])


def rfc9814_check(h):
    """REFERENCE: RFC 9814 (July 2025) section 4, digestAlgorithm table: id-slh-dsa-sha2-192s -> SHA-512.
    MEASURED: the digest each sealer actually writes for slh192, and what Bouncy Castle picks by
    default for each suite."""
    entry = PROFILES["slh192"]
    out = {"reference": "RFC 9814 section 4 (Signed-Data Conventions), digestAlgorithm: the table lists "
                        "id-slh-dsa-sha2-192s with SHA-512; with signed attributes present the hash MUST "
                        "produce at least twice the SLH-DSA tree hash size. OID for SHA-512: RFC 5754 section 2.4.",
           "suite_signature_oid": entry.signature_oid, "suite_digest_oid": entry.digest_oid,
           "pin_matches_table": entry.signature_oid == SLH_DSA_SHA2_192S and entry.digest_oid == SHA512,
           "measured_digest_by_sealer": {}, "bc_default_digest_by_suite": {}}
    for sealer in ("pq-openssl",) + (("bc",) if h.classpath else ()):
        for layout in ("v1", "v2"):
            try:
                out["measured_digest_by_sealer"][f"{sealer}/{layout}"] = digest_oid(h.seal(sealer, "slh192", layout))
            except Exception as exc:  # noqa: BLE001
                out["measured_digest_by_sealer"][f"{sealer}/{layout}"] = f"error: {exc}"[:300]
    if h.classpath:
        for suite in SUITES:
            try:
                out["bc_default_digest_by_suite"][suite] = digest_oid(h.seal("bc", suite, "v2"))
            except Exception as exc:  # noqa: BLE001
                out["bc_default_digest_by_suite"][suite] = f"error: {exc}"[:300]
    out["status"] = "pass" if out["pin_matches_table"] and all(
        v == SHA512 for v in out["measured_digest_by_sealer"].values()) else "FAIL"
    return out


# ---------------------------------------------------------------- host plumbing

def run_pytest(env):
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "junit.xml"
        started = time.time()
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                               f"--junitxml={report}"], cwd=ROOT, env=env, capture_output=True, timeout=3600)
        result = {"exit": proc.returncode, "seconds": round(time.time() - started, 1),
                  "tail": proc.stdout.decode(errors="replace").strip().splitlines()[-3:]}
        if report.exists():
            suite = ET.parse(report).getroot()
            suite = suite.find("testsuite") if suite.tag == "testsuites" else suite
            for k in ("tests", "failures", "errors", "skipped"):
                result[k] = int(suite.get(k, 0))
            result["failed"] = [f"{c.get('classname')}::{c.get('name')}" for c in suite.iter("testcase")
                                if c.find("failure") is not None or c.find("error") is not None]
    return result


def prepare_bc(bc_dir, work):
    jars = []
    for name, digest in JAR_DIGESTS.items():
        path = (bc_dir / name).resolve(strict=True)
        if sha256(path.read_bytes()) != digest:
            raise SystemExit(f"{name} does not match the recorded Bouncy Castle 1.87 digest")
        jars.append(str(path))
    classes = work / "peer"
    classes.mkdir()
    proc = subprocess.run(["javac", "-cp", os.pathsep.join(jars), "-d", str(classes), str(PEER)],
                          capture_output=True, timeout=300)
    if proc.returncode:
        raise SystemExit("CmsPeerSuites.java did not compile:\n" + proc.stderr.decode(errors="replace")[:3000])
    return os.pathsep.join([str(classes), *jars])


def tool_version(argv):
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=60)
        return (proc.stdout + proc.stderr).decode(errors="replace").strip().splitlines()[0]
    except (OSError, IndexError, subprocess.SubprocessError) as exc:
        return f"unavailable: {exc}"


def git(*args):
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=30,
                              check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Lane 32 qualification for Protocol-Q")
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--sha256", required=True, help="Approved SHA-256 of the OpenSSL executable")
    parser.add_argument("--bc-dir", type=Path, help="Folder with the three Bouncy Castle 1.87 JARs")
    parser.add_argument("--signing-keys", type=Path, help="Folder with ed25519.pem and ml-dsa-65.pem")
    parser.add_argument("--skip-pytest", action="store_true", help="Development only; the evidence says so")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    provider = Provider(args.openssl, args.sha256)
    keys = evidence_sig.load_keys(args.signing_keys) if args.signing_keys else evidence_sig.ephemeral_keys()
    env = {**os.environ, "PROTOCOL_Q_OPENSSL": str(args.openssl), "PROTOCOL_Q_OPENSSL_SHA256": args.sha256}
    started = time.time()
    pytest_result = {"skipped_by_flag": True} if args.skip_pytest else run_pytest(env)
    with tempfile.TemporaryDirectory(prefix="protocol-q-lane32-") as tmp:
        work = Path(tmp)
        (work / "work").mkdir()
        classpath = prepare_bc(args.bc_dir, work) if args.bc_dir else None
        h = Host(provider, classpath, work)
        cells = run_matrix(h)
        vectors = vector_checks(h)
        rfc = rfc9814_check(h)

    host = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}.get(platform.system(), platform.system().lower())
    arch = platform.machine().lower().replace("amd64", "x86_64")
    passed = sum(c["status"] == "pass" for c in cells)
    status = git("status", "--porcelain", "--untracked-files=no")
    import cryptography
    evidence = {
        "schema": "aether.lane32-qualification/v1",
        "repository": "AetherAi4/Protocol-Q",
        "subject": "protocol-q",
        "label": "MEASURED",
        "commit": git("rev-parse", "HEAD"),
        "worktree_clean": status == "" if status is not None else None,
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "seconds": round(time.time() - started, 1),
        "host": {"os": host, "arch": arch, "platform": platform.platform(), "python": platform.python_version(),
                 "cryptography": cryptography.__version__},
        "openssl": {"version": provider.version, "sha256": provider.sha256},
        "java": tool_version(["java", "-version"]) if classpath else "not used",
        "bouncy_castle": {"jars_sha256": JAR_DIGESTS, "peer_source_sha256": sha256(PEER.read_bytes())}
        if classpath else "not run: no --bc-dir",
        "signer": {"key_kind": "provided" if args.signing_keys else "ephemeral",
                   "key_set_sha256": evidence_sig.public_fingerprint(keys)},
        "pytest": pytest_result,
        "metric": {"os": host, "cells_defined": len(cells), "cells_passed": passed,
                   "by_opener": {o: [sum(c["status"] == "pass" for c in cells if c["opener"] == o),
                                     sum(c["opener"] == o for c in cells)] for o in ACTORS}},
        "rfc9814": rfc,
        "vectors": vectors,
        "failures": [c for c in cells if c["status"] != "pass"],
        "cells": cells,
    }
    out = args.out or ROOT / "evidence" / f"lane32.{host}-{arch}.json"
    out.write_text(json.dumps(evidence, indent=1) + "\n", encoding="utf-8", newline="\n")
    sig = evidence_sig.sign_file(out, keys, evidence["signer"]["key_kind"])
    evidence_sig.verify_file(out)
    vec_ok = sum(v["status"] == "pass" for v in vectors)
    print(f"{host}-{arch}: matrix {passed}/{len(cells)} cells pass | vectors {vec_ok}/{len(vectors)} | "
          f"RFC 9814 {rfc['status']} | pytest {pytest_result.get('tests', '-')} run, "
          f"{pytest_result.get('failures', 0) + pytest_result.get('errors', 0)} failed")
    for c in evidence["failures"][:60]:
        print(f"  FAIL {c['suite']}/{c['layout']} {c['sealer']}->{c['opener']} {c['control']}: "
              f"{c.get('detail', '')[:160]}")
    print(f"evidence {out}\nsignature {sig}")
    clean = (passed == len(cells) and vec_ok == len(vectors) and rfc["status"] == "pass"
             and not args.skip_pytest and pytest_result.get("failures", 1) + pytest_result.get("errors", 1) == 0)
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
