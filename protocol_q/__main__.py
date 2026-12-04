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
    mission = commands.add_parser("mission", help="Comm-ops mission keys and 96-bit briefings")
    actions = mission.add_subparsers(dest="mission_command", required=True)
    new = actions.add_parser("new", help="Create a mission file with a fresh key (seal it before sending)")
    new.add_argument("--id", required=True)
    new.add_argument("--target-digest", required=True, help="From `protocol-q ibm-probe`")
    new.add_argument("--not-after", required=True, help="UTC time, e.g. 2026-12-31T00:00:00Z")
    new.add_argument("output", type=Path)
    for name, text in (("brief", "Print the 12-byte briefing for one 8-byte message"),
                       ("accept", "Check a received briefing and print its message"),
                       ("send", "Carry one briefing through a Qiskit backend and check the readout")):
        sub = actions.add_parser(name, help=text)
        sub.add_argument("mission", type=Path)
        sub.add_argument("--index", type=int, required=True)
        if name != "accept":
            sub.add_argument("--message", required=True, help="16 hex characters")
        if name == "accept":
            sub.add_argument("--briefing", required=True, help="24 hex characters")
            sub.add_argument("--target-digest", required=True)
        if name == "send":
            sub.add_argument("--live-backend", help="Named IBM backend; default is the local FakeFez model")
            sub.add_argument("--shots", type=int, default=8)
    args = parser.parse_args()
    if args.command == "inventory":
        from .inventory import run_inventory
        raise SystemExit(run_inventory(args))
    if args.command == "mission":
        from .commops import MissionError
        try:
            result = _mission(args)
        except (MissionError, FileExistsError, ValueError) as exc:
            parser.exit(2, f"Protocol-Q refused: {exc or 'destination already exists'}\n")
        print(json.dumps(result, indent=2))
        return
    if args.command == "compare":
        suites = (PRIMARY, *((CNSA2,) if args.cnsa2 else ()), *(BASELINES if args.baselines else ()))
        result = compare(Provider(args.openssl, args.sha256), suites, args.repeats)
    elif args.command in ("seal", "open", "keygen", "fingerprint", "enroll"):
        return handle(parser, args)
    else:
        from .ibm import probe
        result = probe(args.live_backend)
    print(json.dumps(result, indent=2))


def _mission(args):
    from . import commops
    if args.mission_command == "new":
        commops.write_mission(commops.new_mission(args.id, args.target_digest, args.not_after), args.output)
        return {"operation": "mission new", "output": str(args.output),
                "next": "Seal this file to the other person with `protocol-q seal --profile v2`."}
    mission = commops.load_mission(args.mission)
    if args.mission_command == "accept":
        message = commops.accept(mission, args.index, bytes.fromhex(args.briefing),
                                 target_digest=args.target_digest)
        return {"operation": "mission accept", "message": message.hex()}
    sent = commops.briefing(mission, args.index, bytes.fromhex(args.message))
    if args.mission_command == "brief":
        return {"operation": "mission brief", "briefing": sent.hex()}
    from .commops_ibm import send_briefing
    result = send_briefing(sent, args.live_backend, args.shots)
    received = result.pop("received")
    message = commops.accept(mission, args.index, received, target_digest=result["target_digest"])
    return {"operation": "mission send", **result, "message": message.hex()}


if __name__ == "__main__":
    main()
