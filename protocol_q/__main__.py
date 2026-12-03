import argparse
import json
from pathlib import Path

from .comparison import BASELINES, PRIMARY, Provider, compare


def main():
    parser = argparse.ArgumentParser(prog="protocol-q")
    commands = parser.add_subparsers(dest="command", required=True)
    benchmark = commands.add_parser("compare", help="Run native CMS public-fixture controls")
    benchmark.add_argument("--openssl", required=True, type=Path)
    benchmark.add_argument("--sha256", required=True, help="Approved executable SHA-256")
    benchmark.add_argument("--baselines", action="store_true", help="Also measure RSA and P-256")
    benchmark.add_argument("--repeats", type=int, default=3)
    for action, key_help in (("seal", "Sender signing key"), ("open", "Recipient decapsulation key")):
        command = commands.add_parser(action)
        command.add_argument("--openssl", type=Path, required=True)
        command.add_argument("--sha256", required=True)
        command.add_argument("--sender-cert", type=Path, required=True)
        command.add_argument("--recipient-cert", type=Path, required=True)
        command.add_argument("--key", type=Path, required=True, help=key_help)
        command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)
    ibm = commands.add_parser("ibm-probe", help="Compile a public circuit and fingerprint its target")
    ibm.add_argument("--live-backend", help="Read the named IBM target using a configured account; compile only")
    args = parser.parse_args()
    if args.command == "compare":
        suites = (PRIMARY, *BASELINES) if args.baselines else (PRIMARY,)
        result = compare(Provider(args.openssl, args.sha256), suites, args.repeats)
    elif args.command in ("seal", "open"):
        from .delivery import deliver_file
        provider = Provider(args.openssl, args.sha256)
        deliver_file(provider, args.command, args.input, args.output, args.recipient_cert,
                     args.sender_cert, args.key)
        result = {"operation": args.command, "output": str(args.output), "profile": PRIMARY.name}
    else:
        from .ibm import probe
        result = probe(args.live_backend)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
