import argparse
import json
from pathlib import Path

from .cli import add_commands, handle
from .comparison import BASELINES, CNSA2, PRIMARY, Provider, compare
from .inventory import add_inventory_command


def main():
    parser = argparse.ArgumentParser(prog="protocol-q")
    commands = parser.add_subparsers(dest="command", required=True)
    benchmark = commands.add_parser("compare", help="Run native CMS public-fixture controls")
    benchmark.add_argument("--openssl", required=True, type=Path)
    benchmark.add_argument("--sha256", required=True, help="Approved executable SHA-256")
    benchmark.add_argument("--baselines", action="store_true", help="Also measure RSA and P-256")
    benchmark.add_argument("--cnsa2", action="store_true", help="Also measure the cnsa2 suite")
    benchmark.add_argument("--repeats", type=int, default=3)
    add_commands(commands, require_pins=False)
    ibm = commands.add_parser("ibm-probe", help="Compile a public circuit and fingerprint its target")
    ibm.add_argument("--live-backend", help="Read the named IBM target using a configured account; compile only")
    add_inventory_command(commands)
    args = parser.parse_args()
    if args.command == "inventory":
        from .inventory import run_inventory
        raise SystemExit(run_inventory(args))
    if args.command == "compare":
        suites = (PRIMARY, *((CNSA2,) if args.cnsa2 else ()), *(BASELINES if args.baselines else ()))
        result = compare(Provider(args.openssl, args.sha256), suites, args.repeats)
    elif args.command in ("seal", "open", "keygen", "fingerprint", "enroll"):
        return handle(parser, args)
    else:
        from .ibm import probe
        result = probe(args.live_backend)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
