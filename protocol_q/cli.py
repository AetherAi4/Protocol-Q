"""Standalone Protocol-Q file transfer commands."""
import argparse
import json
import subprocess
from pathlib import Path

from .delivery import deliver_file, identify
from .provider import PROFILES, Provider


def add_commands(commands, *, require_pins=True):
    for action, key_help in (("seal", "Sender signing key"), ("open", "Recipient decapsulation key")):
        command = commands.add_parser(action)
        command.add_argument("--openssl", type=Path, required=True)
        command.add_argument("--sha256", required=True)
        command.add_argument("--sender-cert", type=Path, required=True)
        command.add_argument("--recipient-cert", type=Path, required=True)
        command.add_argument("--sender-sha256", required=require_pins, help="Authenticated sender certificate DER SHA-256")
        command.add_argument("--recipient-sha256", required=require_pins, help="Authenticated recipient certificate DER SHA-256")
        command.add_argument("--key", type=Path, required=True, help=key_help)
        if action == "seal":
            command.add_argument("--suite", choices=tuple(PROFILES), default="v1",
                                 help="Algorithm suite to seal with (default: v1)")
        else:
            command.add_argument("--min-suite", choices=tuple(PROFILES), default=None,
                                 help="Refuse envelopes below this suite (order: cnsa2 > v1)")
        command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)


def transfer(args):
    provider = Provider(args.openssl, args.sha256)
    suite = getattr(args, "suite", None)
    min_suite = getattr(args, "min_suite", None)
    if args.command == "open":
        with args.input.open("rb") as stream:
            suite = identify(stream.read(16 * 1024 * 1024 + 1))
    deliver_file(provider, args.command, args.input, args.output, args.recipient_cert,
                 args.sender_cert, args.key, sender_sha256=args.sender_sha256, recipient_sha256=args.recipient_sha256,
                 suite=suite or "v1", min_suite=min_suite)
    return {"operation": args.command, "output": str(args.output), "profile": "protocol-q", "suite": suite}


def main():
    parser = argparse.ArgumentParser(prog="protocol-q", description="Seal or open a single-recipient CMS file.")
    add_commands(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args()
    try:
        result = transfer(args)
    except FileExistsError:
        parser.exit(2, "Protocol-Q refused: destination already exists. Choose a new output path.\n")
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"Protocol-Q refused: {exc}\n")
    print(json.dumps(result))
