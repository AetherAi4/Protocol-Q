"""Exercise installed Protocol-Q commands, separated sender/recipient files and an independent CMS peer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
from ssl import PEM_cert_to_DER_cert
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, cwd, *, data=None, success=True):
    result = subprocess.run(args, cwd=cwd, input=data, capture_output=True, timeout=120)
    if success and result.returncode != 0:
        raise RuntimeError(f"{Path(args[0]).name} failed: {result.stderr.decode(errors='replace')[:500]}")
    return result


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify(args, root):
    alice, bob = root / "alice", root / "bob"
    alice.mkdir()
    bob.mkdir()
    check(sha(args.openssl) == args.sha256, "Native binary pin mismatch")
    check(sha(args.older_openssl) == args.older_sha256, "Older native binary pin mismatch")

    def ssl(cwd, *options, data=None):
        return run([args.openssl, *options], cwd, data=data).stdout

    ssl(bob, "genpkey", "-algorithm", "ML-KEM-768", "-out", "bob.key")
    ssl(bob, "pkey", "-in", "bob.key", "-pubout", "-out", "bob.pub.pem")
    shutil.copyfile(bob / "bob.pub.pem", alice / "bob.pub.pem")
    check(sha(bob / "bob.pub.pem") == sha(alice / "bob.pub.pem"), "Recipient pin mismatch")
    (alice / "req.cnf").write_bytes(b"[req]\ndistinguished_name=dn\n[dn]\n")
    for stem in ("alice", "other"):
        ssl(alice, "genpkey", "-algorithm", "ML-DSA-65", "-out", stem + ".key")
        ssl(alice, "req", "-new", "-x509", "-config", "req.cnf", "-key", stem + ".key", "-subj",
            "/CN=" + stem, "-set_serial", "1", "-days", "1", "-out", stem + ".pem")
    ssl(alice, "x509", "-new", "-force_pubkey", "bob.pub.pem", "-CA", "alice.pem", "-CAkey", "alice.key",
        "-set_serial", "2", "-subj", "/CN=Bob", "-days", "1", "-out", "bob.pem")
    for cert in ("alice.pem", "bob.pem", "other.pem"):
        shutil.copyfile(alice / cert, bob / cert)
        check(sha(alice / cert) == sha(bob / cert), "Transferred certificate pin mismatch")
    ssl(bob, "genpkey", "-algorithm", "ML-KEM-768", "-out", "other.key")
    report = alice / "report.txt"
    report.write_bytes(b"public training report\r\n")
    wire, recovered = bob / "delivery.der", bob / "recovered.txt"
    controls = {}

    def transfer(action, source, output, *, fault=None, sender="alice.pem", key=None,
                 native=None, pin=None, preserve=None, reason=None, sender_pin=None, recipient_pin=None):
        sending = action == "seal"
        cli, cwd = (args.sender_cli, alice) if sending else (args.recipient_cli, bob)
        def fixture_pin(name):
            return hashlib.sha256(PEM_cert_to_DER_cert((alice / name).read_text())).hexdigest()

        result = run([cli, action, "--openssl", native or args.openssl, "--sha256", pin or args.sha256,
                      "--sender-cert", sender, "--recipient-cert", "bob.pem",
                      "--sender-sha256", sender_pin or fixture_pin(sender),
                      "--recipient-sha256", recipient_pin or fixture_pin("bob.pem"),
                      "--key", key or ("alice.key" if sending else "bob.key"), source, output],
                     cwd, success=fault is None)
        if fault:
            check(result.returncode == 2 and not result.stdout, fault + " returned unexpected status")
            if reason:
                check(reason.encode() in result.stderr, fault + " did not reach expected check")
            if preserve is None:
                check(not output.exists(), fault + " created output")
            else:
                check(output.read_bytes() == preserve, fault + " replaced existing output")
            controls[fault] = {"exit": result.returncode, "new_output": False}
        else:
            check(json.loads(result.stdout)["operation"] == action, "Unexpected success receipt")

    native_wire = alice / "delivery.der"
    transfer("seal", report, native_wire)
    shutil.copyfile(native_wire, wire)
    transfer("open", wire, recovered)
    check(sha(report) == sha(recovered), "CLI to CLI mismatch")
    java = ["java", "-Xmx256m", "-cp", args.classpath, "CmsPeer"]
    run([*java, "open", "bob.pem", "alice.pem", "bob.key", wire, "peer-open"], bob)
    check(sha(bob / "peer-open") == sha(report), "CLI to Java mismatch")
    run([*java, "seal", "bob.pem", "alice.pem", "alice.key", report, "peer.der"], alice)
    shutil.copyfile(alice / "peer.der", bob / "peer.der")
    transfer("open", bob / "peer.der", bob / "from-peer")
    check(sha(bob / "from-peer") == sha(report), "Java to CLI mismatch")

    def flip(data):
        return data[:-1] + bytes([data[-1] ^ 1])

    denied = bob / "denied"
    bad = bob / "damaged.der"
    bad.write_bytes(flip(wire.read_bytes()))
    transfer("open", bad, denied, fault="changed_signature")
    transfer("open", wire, denied, fault="wrong_trusted_sender", sender="other.pem")
    transfer("open", wire, denied, fault="wrong_recipient_key", key="other.key")
    transfer("open", wire, denied, fault="wrong_sender_pin", sender_pin="0" * 64, reason="fingerprint mismatch")
    transfer("seal", report, denied, fault="wrong_recipient_pin", recipient_pin="0" * 64, reason="fingerprint mismatch")
    (bob / "multiple.pem").write_bytes((bob / "other.pem").read_bytes() + (bob / "alice.pem").read_bytes())
    transfer("open", wire, denied, fault="multiple_trusted_senders", sender="multiple.pem",
             sender_pin="0" * 64, reason="one authenticated PEM")
    verify_flags = ("cms", "-verify", "-binary", "-inform", "DER", "-nointern", "-certfile", "alice.pem", "-noverify")
    inner = ssl(alice, *verify_flags, data=wire.read_bytes())
    damaged_inner = flip(inner)
    resigned = ssl(alice, "cms", "-sign", "-binary", "-nodetach", "-nocerts", "-outform", "DER",
                   "-signer", "alice.pem", "-inkey", "alice.key", data=damaged_inner)
    check(ssl(alice, *verify_flags, data=resigned) == damaged_inner, "Fault lost its valid signature")
    bad.write_bytes(resigned)
    transfer("open", bad, denied, fault="resigned_bad_tag")
    transfer("open", wire, denied, native=args.older_openssl, pin=args.older_sha256,
             fault="unsupported_provider", reason="qualification range")
    recovered.write_bytes(b"preserve existing destination")
    transfer("open", wire, recovered, preserve=b"preserve existing destination",
             fault="existing_destination", reason="destination already exists")
    large = alice / "large.bin"
    limit = 16 * 1024 * 1024
    large.write_bytes(b"Q" * (limit - 8192))
    transfer("seal", large, alice / "large.der")
    transfer("open", alice / "large.der", bob / "large-open")
    check(sha(large) == sha(bob / "large-open"), "Near-limit recovery failed")
    with large.open("ab") as stream:
        stream.write(bytes(8192))
    transfer("seal", large, denied, fault="envelope_over_limit", reason="Result exceeds")
    with large.open("ab") as stream:
        stream.write(b"Q")
    transfer("seal", large, denied, fault="input_over_limit", reason="Input exceeds")
    return {"scope": "automated two-directory fixture on one host", "source_sha256": sha(report),
            "cli_to_java_sha256": sha(bob / "peer-open"), "java_to_cli_sha256": sha(bob / "from-peer"),
            "cli_to_cli_exact": True, "cli_envelope_sha256": sha(wire), "near_limit_plaintext_bytes": limit - 8192,
            "near_limit_envelope_bytes": (alice / "large.der").stat().st_size, "refusals": controls,
            "provider": ssl(alice, "version").decode().strip(), "openssl_sha256": args.sha256,
            "older_openssl_sha256": args.older_sha256,
            "peer_classpath_sha256": {Path(j).name: sha(Path(j)) for j in args.classpath.split(os.pathsep)
                                      if Path(j).is_file()},
            "peer_source_sha256": sha(Path(__file__).with_name("CmsPeer.java"))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sender-cli", "recipient-cli", "openssl", "older-openssl"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(strict=True), required=True)
    for name in ("sha256", "older-sha256", "classpath"):
        parser.add_argument("--" + name, required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(verify(options, Path(folder)), indent=2))
