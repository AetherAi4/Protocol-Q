"""Standalone Protocol-Q file transfer commands."""
import argparse
import json
import subprocess
from pathlib import Path

from .delivery import deliver_file
from .provider import PRIMARY, Provider


def add_commands(commands, *, require_pins=True):
    for action, key_help in (("seal", "Sender signing key"), ("open", "Recipient decapsulation key")):
        command = commands.add_parser(action)
        command.add_argument("--profile", choices=("v1", "v2"), default="v1",
                             help="Delivery profile (default: v1)")
        command.add_argument("--openssl", type=Path, required=True)
        command.add_argument("--sha256", required=True)
        command.add_argument("--sender-cert", type=Path, required=True)
        command.add_argument("--recipient-cert", type=Path, required=True)
        command.add_argument("--sender-sha256", required=require_pins, help="Authenticated sender certificate DER SHA-256")
        command.add_argument("--recipient-sha256", required=require_pins, help="Authenticated recipient certificate DER SHA-256")
        command.add_argument("--key", type=Path, required=True, help=key_help)
        command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)


def transfer(args):
    provider = Provider(args.openssl, args.sha256)
    deliver_file(provider, args.command, args.input, args.output, args.recipient_cert,
                 args.sender_cert, args.key, sender_sha256=args.sender_sha256,
                 recipient_sha256=args.recipient_sha256, profile=args.profile)
    profile = "protocol-q-v2" if args.profile == "v2" else PRIMARY.name
    return {"operation": args.command, "output": str(args.output), "profile": profile}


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
