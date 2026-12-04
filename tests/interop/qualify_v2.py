"""Qualify the installed v2 CLI against a separately compiled Bouncy Castle peer."""
import argparse
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

from pyasn1.codec.der import decoder
from pyasn1_alt_modules import rfc5652


ENVELOPE_LIMIT = 16 * 1024 * 1024
FILE_LIMIT = ENVELOPE_LIMIT - 8192
AUTH_ENVELOPED = "1.2.840.113549.1.9.16.1.23"
JAR_DIGESTS = {
    "bcprov-jdk18on-1.87.jar": "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa",
    "bcpkix-jdk18on-1.87.jar": "a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1",
    "bcutil-jdk18on-1.87.jar": "af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, msg):
    if not condition:
        raise RuntimeError(msg)


def run(argv, root, *, data=None, success=True):
    proc = subprocess.run(argv, cwd=root, input=data, capture_output=True, timeout=120)
    if success:
        check(proc.returncode == 0, f"{Path(argv[0]).name} failed: {proc.stderr.decode(errors='replace')[:700]}")
    return proc


def changed(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def cms_content(wire):
    value, trailing = decoder.decode(wire, asn1Spec=rfc5652.ContentInfo())
    check(not trailing and str(value["contentType"]) == AUTH_ENVELOPED, "Expected AuthEnvelopedData")
    return value["content"].asOctets()


def verify(args, root):
    check(sha(args.openssl.read_bytes()) == args.sha256, "Native binary pin mismatch")
    check(sha(args.older_openssl.read_bytes()) == args.older_sha256, "Older native binary pin mismatch")
    jar_paths = [Path(part) for part in args.classpath.split(os.pathsep) if Path(part).is_file()]
    jars = {jar.name: sha(jar.read_bytes()) for jar in jar_paths}
    check(jars == JAR_DIGESTS and len(jar_paths) == len(jars), "Unexpected Bouncy Castle classpath")
    java_bin = Path(shutil.which("java")).resolve(strict=True)
    java = [java_bin, "-Xmx512m", "-cp", args.classpath]
    providers = {}

    def ssl(*opts, data=None):
        return run([args.openssl, *opts], root, data=data).stdout

    def sender_cert(stem, subject):
        ssl("req", "-new", "-x509", "-config", "req.cnf", "-key", f"{stem}.key",
            "-subj", subject, "-set_serial", "1", "-days", "1", "-out", f"{stem}.pem")

    def recipient_cert(ca, output):
        ssl("x509", "-new", "-force_pubkey", "bob.pub.pem", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key",
            "-set_serial", "2", "-subj", "/CN=Bob", "-days", "1", "-out", output)

    (root / "req.cnf").write_bytes(b"[req]\ndistinguished_name=dn\n[dn]\n")
    for stem in ("alice", "other"):
        ssl("genpkey", "-algorithm", "ML-DSA-65", "-out", f"{stem}.key")
        sender_cert(stem, "/CN=" + stem)
    for stem in ("bob", "wrong"):
        ssl("genpkey", "-algorithm", "ML-KEM-768", "-out", f"{stem}.key")
    ssl("pkey", "-in", "bob.key", "-pubout", "-out", "bob.pub.pem")
    recipient_cert("alice", "bob.pem")

    def cert_pin(name):
        if name not in providers:
            providers[name] = sha(ssl("x509", "-in", name, "-outform", "DER"))
        return providers[name]

    sender_pin, recipient_pin = cert_pin("alice.pem"), cert_pin("bob.pem")
    refusals, positive, overhead = {}, {}, {}

    def command(engine, action, src, dst, *, sender="alice.pem", recipient="bob.pem",
                s_pin=True, r_pin=True, key=None, profile="v2", older=False):
        default_key = "alice.key" if action == "seal" else "bob.key"
        s_pin = cert_pin(sender) if s_pin is True else s_pin
        r_pin = cert_pin(recipient) if r_pin is True else r_pin
        if engine == "java":
            if profile == "v1":
                return [*java, "CmsPeer", action, recipient, sender, key or default_key, src, dst]
            options = [pin for pin in (s_pin, r_pin) if pin is not None]
            return [*java, "CmsPeerV2", action, recipient, sender, key or default_key, src, dst, *options]
        program = args.sender_cli if action == "seal" else args.recipient_cli
        ssl_bin, ssl_pin = (args.older_openssl, args.older_sha256) if older else (args.openssl, args.sha256)
        cmd = [program, action, "--profile", profile, "--openssl", ssl_bin, "--sha256", ssl_pin,
               "--sender-cert", sender, "--recipient-cert", recipient, "--key", key or default_key]
        for flag, value in (("--sender-sha256", s_pin), ("--recipient-sha256", r_pin)):
            if value is not None:
                cmd.extend([flag, value])
        return [*cmd, src, dst]

    def refuse(label, engine, action, src, *, reason=None, preserve=None, **opts):
        dst = root / "denied"
        if preserve is not None:
            dst.write_bytes(preserve)
        proc = run(command(engine, action, src, dst, **opts), root, success=False)
        check(proc.returncode == 2 and not proc.stdout, label + " did not produce a refusal")
        if reason is not None:
            check(reason.encode() in proc.stderr, label + " did not reach the expected gate")
        if preserve is None:
            check(not dst.exists(), label + " created a destination")
        else:
            check(dst.read_bytes() == preserve, label + " changed the destination")
            dst.unlink()
        refusals[label] = {"reader_or_writer": engine, "exit": proc.returncode, "new_output_bytes": 0,
                           "destination_preserved": preserve is not None, "expected_gate": reason}

    def exchange(label, payload):
        source = root / "document"
        source.write_bytes(payload)
        for writer, reader in (("native", "java"), ("java", "native")):
            wire = root / f"{writer}-{label}.der"
            output = root / "recovered"
            start = time.perf_counter()
            run(command(writer, "seal", source, wire), root)
            seal_ms = (time.perf_counter() - start) * 1000
            start = time.perf_counter()
            run(command(reader, "open", wire, output), root)
            open_ms = (time.perf_counter() - start) * 1000
            recovered = output.read_bytes()
            check(recovered == payload, label + " changed the plaintext")
            output.unlink()
            encoded = wire.read_bytes()
            positive[f"{writer}_to_{reader}_{label}"] = {
                "input_sha256": sha(payload), "output_sha256": sha(recovered), "envelope_sha256": sha(encoded),
                "sender_certificate_sha256": sender_pin, "recipient_certificate_sha256": recipient_pin,
                "file_bytes": len(payload), "envelope_bytes": len(encoded),
                "seal_ms": round(seal_ms, 3), "open_ms": round(open_ms, 3),
            }
            if label in ("short", "1mib"):
                legacy = root / "v1.der"
                run(command(writer, "seal", source, legacy, profile="v1"), root)
                v1_size = legacy.stat().st_size
                overhead[f"{writer}_{label}"] = {
                    "file_bytes": len(payload), "v1_envelope_bytes": v1_size, "v2_envelope_bytes": len(encoded),
                    "v2_overhead_bytes": len(encoded) - len(payload), "v2_minus_v1_bytes": len(encoded) - v1_size,
                }
                if label == "short" and writer == "native":
                    refuse("v1_as_v2_native", "native", "open", legacy, reason="outside the Protocol-Q profile")
                    refuse("v1_as_v2_java", "java", "open", legacy, reason="outside the Protocol-Q v2 profile")
                legacy.unlink()

    short = b"public synthetic report\r\n\x00\xff"
    for label, payload in (("empty", b""), ("short", short), ("1mib", bytes(range(256)) * 4096),
                           ("file_ceiling", b"Q" * FILE_LIMIT)):
        exchange(label, payload)
    native_valid = root / "native-short.der"
    java_valid = root / "java-short.der"
    refuse("v2_as_v1_native", "native", "open", java_valid, profile="v1", reason="outside the Protocol-Q profile")

    def native_sign(inner):
        return ssl("cms", "-sign", "-binary", "-nodetach", "-nocerts", "-nosmimecap", "-outform", "DER",
                   "-econtent_type", AUTH_ENVELOPED, "-signer", "alice.pem", "-inkey", "alice.key", data=inner)

    def verify_signature(wire):
        return ssl("cms", "-verify", "-binary", "-inform", "DER", "-nointern", "-noverify", "-certfile",
                   "alice.pem", data=wire)

    def fault_wire(writer, fault, data, operation="frame"):
        source, wire = root / "fault-input", root / f"{writer}-{fault}.der"
        if writer == "native":
            if operation == "frame":
                cipher = ssl("cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm", "-aes256-wrap",
                             "-recip", "bob.pem", "-recip_kdf", "HKDF-SHA256", data=data)
                data = cms_content(cipher)
            wire.write_bytes(native_sign(data))
        else:
            source.write_bytes(data)
            run([*java, "CmsPeerV2Fixture", operation, "bob.pem", "alice.pem", "alice.key", source, wire], root)
        verify_signature(wire.read_bytes())
        return wire

    def frame(data):
        return (b"PQFILE\x00\x02\x01\x20" + bytes.fromhex(sender_pin) + b"\x02\x20" + bytes.fromhex(recipient_pin)
                + len(data).to_bytes(4, "big") + data)

    framed = frame(short)
    malformed = "Malformed Protocol-Q v2 identity frame"
    bad_size = "Invalid Protocol-Q v2 file length"
    faults = {
        "protected_sender_mismatch": (changed(framed, 10), "Protected sender fingerprint mismatch"),
        "protected_recipient_mismatch": (changed(framed, 44), "Protected recipient fingerprint mismatch"),
        "absent_sender": (framed[:8] + framed[42:], malformed),
        "absent_recipient": (framed[:42] + framed[76:], malformed),
        "bad_sender_length": (changed(framed, 9), malformed),
        "bad_recipient_tag": (changed(framed, 42), malformed),
        "duplicate_sender": (framed[:42] + framed[8:42] + framed[42:], malformed),
        "duplicate_recipient": (framed[:76] + framed[42:76] + framed[76:], bad_size),
        "reordered": (framed[:8] + framed[42:76] + framed[8:42] + framed[76:], malformed),
        "unknown_version": (changed(framed, 7), malformed),
        "length_mismatch": (changed(framed, 79), bad_size),
        "trailing_data": (framed + b"Q", bad_size),
        "protected_file_over_ceiling": (frame(b"Q" * (FILE_LIMIT + 1)), bad_size),
    }
    (root / "multiple.pem").write_bytes((root / "other.pem").read_bytes() + (root / "alice.pem").read_bytes())
    for writer, reader, wire in (("native", "java", native_valid), ("java", "native", java_valid)):
        for label, (data, reason) in faults.items():
            fault = fault_wire(writer, label, data)
            refuse(f"{writer}_to_{reader}_{label}", reader, "open", fault, reason=reason)
            fault.unlink()
        tampered = root / "tampered"
        original = wire.read_bytes()
        tampered.write_bytes(changed(original, len(original) - 1))
        refuse(f"{reader}_changed_signature", reader, "open", tampered)
        signed_content = verify_signature(original)
        damaged = changed(signed_content, len(signed_content) - 1)
        valid_signature = fault_wire(writer, "bad_tag", damaged, "sign")
        check(verify_signature(valid_signature.read_bytes()) == damaged, "Bad GCM tag fixture lost valid signature")
        refuse(f"{reader}_resigned_bad_tag", reader, "open", valid_signature)
        for label, opts in (
            ("wrong_trusted_sender", {"sender": "other.pem"}),
            ("wrong_recipient_key", {"key": "wrong.key"}),
            ("wrong_sender_pin", {"s_pin": "0" * 64, "reason": "fingerprint mismatch"}),
            ("wrong_recipient_pin", {"r_pin": "0" * 64, "reason": "fingerprint mismatch"}),
            ("malformed_pin", {"r_pin": "z" * 64}),
            ("missing_pin", {"s_pin": None}),
            ("multiple_trusted_senders", {"sender": "multiple.pem", "s_pin": sender_pin,
                                          "reason": "one authenticated PEM"}),
            ("existing_destination", {"preserve": b"previous output"}),
        ):
            refuse(f"{reader}_{label}", reader, "open", wire, **opts)
    refuse("native_unsupported_provider", "native", "open", java_valid, older=True, reason="qualification range")

    oversized = root / "oversized"
    oversized.write_bytes(b"Q" * (FILE_LIMIT + 1))
    malformed_envelope = root / "boundary.der"
    malformed_envelope.write_bytes(bytes(ENVELOPE_LIMIT))
    for engine in ("native", "java"):
        refuse(f"{engine}_file_ceiling_plus_one", engine, "seal", oversized, reason=str(FILE_LIMIT))
        refuse(f"{engine}_exact_envelope_ceiling_reaches_der", engine, "open", malformed_envelope,
               reason="DER")
    with malformed_envelope.open("ab") as stream:
        stream.write(b"\x00")
    for engine in ("native", "java"):
        refuse(f"{engine}_envelope_ceiling_plus_one", engine, "open", malformed_envelope, reason=str(ENVELOPE_LIMIT))

    # A valid large issuer name increases the envelope overhead independently of plaintext size.
    shutil.copyfile(root / "alice.key", root / "wide.key")
    sender_cert("wide", "/CN=Wide" + ("/OU=" + "Q" * 60) * 40)
    recipient_cert("wide", "wide-bob.pem")
    (root / "document").write_bytes(b"Q" * FILE_LIMIT)
    for engine in ("native", "java"):
        refuse(f"{engine}_seal_envelope_over_ceiling", engine, "seal", root / "document",
               sender="wide.pem", recipient="wide-bob.pem", key="wide.key", reason="Result exceeds")

    return {
        "profile": "protocol-q-v2", "scope": "installed standalone CLI and independent CMS peer, synthetic files",
        "platform": {"system": platform.system(), "release": platform.release(), "architecture": platform.machine()},
        "toolchain": {
            "python": platform.python_version(), "python_executable_sha256": sha(Path(sys.executable).read_bytes()),
            "python_dependencies": {name: metadata.version(name) for name in ("pyasn1", "pyasn1-alt-modules")},
            "openssl": ssl("version").decode().strip(), "openssl_sha256": args.sha256,
            "older_openssl": run([args.older_openssl, "version"], root).stdout.decode().strip(),
            "older_openssl_sha256": args.older_sha256,
            "java": run([java_bin, "-version"], root).stderr.decode().strip(), "java_sha256": sha(java_bin.read_bytes()),
            "bouncy_castle_sha256": jars,
            "sources_sha256": {p.name: sha(p.read_bytes()) for p in (
                Path(__file__), Path(__file__).with_name("CmsPeerV2.java"), Path(__file__).with_name("CmsPeerV2Fixture.java")
            )},
        },
        "counts": {"positive": len(positive), "refused": len(refusals)},
        "positives": positive, "refusals": refusals, "overhead": overhead,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sender-cli", "recipient-cli", "openssl", "older-openssl"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(strict=True), required=True)
    for name in ("sha256", "older-sha256", "classpath"):
        parser.add_argument("--" + name, required=True)
    options = parser.parse_args()
    options.classpath = os.pathsep.join(str(Path(part).resolve(strict=True))
                                        for part in options.classpath.split(os.pathsep))
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(verify(options, Path(folder)), indent=2))
