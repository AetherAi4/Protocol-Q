"""Standalone Protocol-Q file transfer commands."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from .backend import OpenSSLBackend
from . import fpwords, identity, psk
from .delivery import deliver_file
from .identity import (enroll, fingerprint, format_fingerprint, keygen, operation_files,
                       peer_for_transfer, single_cert)
from .provider import PRIMARY, PROFILES, Provider

BACKENDS = ("native", "openssl")
DEFAULT_BACKEND = "openssl"   # native becomes the default only after Lane 20 acceptance
BACKEND_HELP = ("CMS engine. 'openssl' is the qualified reference and needs --openssl/--sha256. "
                "'native' (PREVIEW, not yet qualified) needs nothing else installed. Default: %(default)s")


def _backend_options(command):
    command.add_argument("--backend", choices=BACKENDS, default=DEFAULT_BACKEND, help=BACKEND_HELP)
    command.add_argument("--openssl", type=Path, help="OpenSSL executable (openssl backend)")
    command.add_argument("--sha256", help="Approved OpenSSL executable SHA-256 (openssl backend)")


def _openssl_for_checks(command):
    note = " (only needed for slh192 identities)"
    command.add_argument("--openssl", type=Path, help="OpenSSL executable" + note)
    command.add_argument("--sha256", help="Approved OpenSSL executable SHA-256" + note)


def add_commands(commands, *, require_pins=True):
    for action, key_help in (("seal", "Your private key file (signing)"),
                             ("open", "Your private key file (decryption)")):
        command = commands.add_parser(action)
        _backend_options(command)
        peer = "--to" if action == "seal" else "--from"
        command.add_argument(peer, dest="peer", metavar="NAME|FILE.pem",
                             help="Enrolled peer name, or their .pem together with --expect")
        command.add_argument("--expect", help="Peer fingerprint, confirmed with them (required with a .pem): "
                                                "64 hex digits, the 25 words, or the QR payload")
        command.add_argument("--cert", type=Path, help="Your identity .pem (default: the --key path with .pem)")
        command.add_argument("--sender-cert", type=Path)
        command.add_argument("--recipient-cert", type=Path)
        command.add_argument("--sender-sha256", help="Authenticated sender certificate DER SHA-256")
        command.add_argument("--recipient-sha256", help="Authenticated recipient certificate DER SHA-256")
        command.add_argument("--key", type=Path, required=True, help=key_help)
        command.add_argument("--profile", choices=("v1", "v2"), default="v1",
                             help="Wire layout: v1, or v2 which seals both identities inside (default: v1)")
        if action == "seal":
            command.add_argument("--suite", choices=tuple(PROFILES), default="v1",
                                 help="Algorithm suite to seal with (default: v1)")
        else:
            command.add_argument("--min-suite", choices=("v1", "cnsa2"), default=None,
                                 help="Refuse envelopes below this suite (order: cnsa2 > v1; "
                                      "slh192 sits level with v1)")
        command.add_argument("--psk-file", type=Path,
                             help="Pre-shared key file (32 to 1024 bytes) for the extra layer; "
                                  "needs --profile v2 and the same file on both sides")
        command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)
        command.set_defaults(require_pins=require_pins)

    gen = commands.add_parser("keygen", help="Create NAME.key (private, 0600) and NAME.pem (share this)")
    _backend_options(gen)
    gen.add_argument("--suite", choices=tuple(PROFILES), default="v1",
                     help="v1: ML-KEM-768 + ML-DSA-65. cnsa2: ML-KEM-1024 + ML-DSA-87. "
                          "slh192: ML-KEM-768 + SLH-DSA-SHA2-192s (openssl backend). Default: v1")
    gen.add_argument("--name", required=True)
    gen.add_argument("--dir", type=Path, default=Path("."))

    fp = commands.add_parser("fingerprint", help="Show the fingerprint to read aloud for an identity .pem")
    fp.add_argument("pem", type=Path)
    fp.add_argument("--words", action="store_true",
                    help="Also show the fingerprint as 25 words (the last word is a checksum)")
    fp.add_argument("--qr", action="store_true",
                    help='Print a QR code of the fingerprint first (needs: pip install "aether-protocol-q[qr]")')
    _openssl_for_checks(fp)

    en = commands.add_parser("enroll", help="Trust a peer's .pem, only if its fingerprint matches")
    en.add_argument("pem", type=Path)
    en.add_argument("--expect", required=True,
                    help="The fingerprint the peer read to you: 64 hex digits, the 25 words, or the QR payload")
    en.add_argument("--name", help="Peer name (default: the file name without .pem)")
    _openssl_for_checks(en)


def _backend(args):
    if args.backend == "native":
        if args.openssl or args.sha256:
            raise ValueError("--openssl and --sha256 apply only to --backend openssl")
        from .native import NativeBackend
        return NativeBackend()
    if not args.openssl or not args.sha256:
        raise ValueError("--backend openssl needs --openssl and --sha256 (or use --backend native)")
    backend = OpenSSLBackend(Provider(args.openssl, args.sha256))
    identity.use_provider(backend.provider)
    return backend


def transfer(args):
    backend = _backend(args)
    if args.psk_file and args.profile != "v2":
        raise ValueError("--psk-file needs --profile v2")
    explicit = (args.sender_cert, args.recipient_cert, args.sender_sha256, args.recipient_sha256)
    if args.expect and not args.peer:
        raise ValueError("--expect goes with --to/--from")
    if args.peer:
        if any(explicit):
            raise ValueError("Use either --to/--from or explicit certificate and pin flags, not both")
        suite = _peer_transfer(args, backend)
    else:
        if args.cert:
            raise ValueError("--cert is used with --to/--from")
        if not (args.sender_cert and args.recipient_cert):
            raise ValueError("Name an enrolled peer with --to/--from, or pass --sender-cert and --recipient-cert")
        if args.require_pins and not (args.sender_sha256 and args.recipient_sha256):
            raise ValueError("Pass --sender-sha256 and --recipient-sha256")
        role = "sign" if args.command == "seal" else "decrypt"
        own_cert = args.sender_cert if role == "sign" else args.recipient_cert
        with operation_files(own_cert, args.key, role) as (_, key):
            suite = deliver_file(backend, args.command, args.input, args.output, args.recipient_cert,
                                 args.sender_cert, key, sender_sha256=args.sender_sha256,
                                 recipient_sha256=args.recipient_sha256, **_choices(args))
    profile = "protocol-q-v2" if args.profile == "v2" else PRIMARY.name
    return {"operation": args.command, "output": str(args.output), "profile": profile,
            "suite": suite, "backend": backend.name, "psk_layer": bool(args.psk_file)}


def _choices(args):
    return {"profile": args.profile, "suite": getattr(args, "suite", "v1"),
            "min_suite": getattr(args, "min_suite", None),
            "psk": psk.load(args.psk_file) if args.psk_file else None}


def _peer_transfer(args, backend):
    own = args.cert or args.key.with_suffix(".pem")
    peer = peer_for_transfer(args.peer, args.expect)
    with tempfile.TemporaryDirectory(prefix="protocol-q-peer-") as folder:
        folder = Path(folder)
        if args.command == "seal":
            sender, sender_pin = single_cert(own, "sign", folder)
            recipient, recipient_pin = single_cert(peer, "decrypt", folder)
            role = "sign"
        else:
            sender, sender_pin = single_cert(peer, "sign", folder)
            recipient, recipient_pin = single_cert(own, "decrypt", folder)
            role = "decrypt"
        with operation_files(own, args.key, role) as (_, key):
            return deliver_file(backend, args.command, args.input, args.output, recipient, sender, key,
                                sender_sha256=sender_pin, recipient_sha256=recipient_pin,
                                **_choices(args))


def identity_command(args):
    if args.command == "keygen":
        provider = None
        if args.backend == "openssl":
            backend = _backend(args)
            provider = backend.provider
        elif args.openssl or args.sha256:
            raise ValueError("--openssl and --sha256 apply only to --backend openssl")
        key, pem, digest = keygen(args.name, args.dir, args.suite, args.backend, provider)
        return {"operation": "keygen", "backend": args.backend, "suite": args.suite,
                "private_key": str(key), "share_this": str(pem),
                "fingerprint": format_fingerprint(digest),
                "next": "Send the .pem to your peer and read this fingerprint to them by voice or in person."}
    if bool(args.openssl) != bool(args.sha256):
        raise ValueError("Pass --openssl and --sha256 together")
    if args.openssl:
        identity.use_provider(Provider(args.openssl, args.sha256))
    if args.command == "fingerprint":
        digest = fingerprint(args.pem)
        result = {"operation": "fingerprint", "backend": "none", "file": str(args.pem),
                  "fingerprint": format_fingerprint(digest)}
        if args.words:
            result["words"] = fpwords.format_words(fpwords.to_words(digest))
        if args.qr:
            print(fpwords.terminal_qr(digest))
            result["qr_payload"] = fpwords.qr_payload(digest)
        return result
    name, target = enroll(args.pem, args.expect, args.name)
    return {"operation": "enroll", "backend": "none", "peer": name, "stored": str(target),
            "fingerprint": format_fingerprint(fingerprint(target))}


def run(args):
    if args.command in ("seal", "open"):
        return transfer(args)
    return identity_command(args)


REFUSALS = (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired)


def handle(parser, args):
    try:
        result = run(args)
    except FileExistsError as exc:
        if exc.filename is not None or not exc.args:
            parser.exit(2, "Protocol-Q refused: destination already exists. Choose a new output path.\n")
        parser.exit(2, f"Protocol-Q refused: {exc}\n")
    except REFUSALS as exc:
        parser.exit(2, f"Protocol-Q refused: {exc}\n")
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(prog="protocol-q", description="Seal or open a single-recipient CMS file.")
    add_commands(parser.add_subparsers(dest="command", required=True))
    handle(parser, parser.parse_args())
