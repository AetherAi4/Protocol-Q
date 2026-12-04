"""Exhaustive single-bit-flip scan of a native envelope (about 1.5 minutes for the outer layer).

Flips every bit of the signed envelope outside the encapsulated content, and every bit of the
inner AuthEnvelopedData re-signed with the sender's real key, and reports any flip that still opens.
The inner scan is slower because each candidate is re-signed. Run from the repository root:

    python tools/native_bitflip_scan.py [--inner]
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from native_helpers import Party  # noqa: E402
from protocol_q.delivery import ProfileMismatch, open_envelope  # noqa: E402
from protocol_q.native import NativeBackend, NativeRefusal  # noqa: E402

NATIVE = NativeBackend()
PLAINTEXT = b"\x00\xffProtocol-Q bit-flip target\x00"


def scan(data, opener, skip=lambda i: False):
    hits, tried = [], 0
    for i in range(len(data)):
        if skip(i):
            continue
        for bit in range(8):
            changed = bytearray(data)
            changed[i] ^= 1 << bit
            tried += 1
            try:
                opener(bytes(changed))
            except (NativeRefusal, ProfileMismatch):
                continue
            hits.append({"offset": i, "bit": bit})
    return {"bytes": len(data), "flips_tried": tried, "flips_that_opened": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--inner", action="store_true", help="Also scan the re-signed inner envelope")
    args = parser.parse_args()
    root = Path(tempfile.mkdtemp(prefix="pq-bitflip-"))
    alice, bob = Party(root / "a", "alice"), Party(root / "b", "bob")
    inner = NATIVE.encrypt_cms(PLAINTEXT, bob.enc_cert)
    wire = NATIVE.sign_cms(inner, alice.sign_cert, alice.sign_key)
    start = wire.index(inner)
    result = {"outer_outside_content": scan(
        wire, lambda m: open_envelope(NATIVE, m, bob.enc_cert, alice.sign_cert, bob.dec_key),
        lambda i: start <= i < start + len(inner))}
    if args.inner:
        result["inner_resigned"] = scan(inner, lambda m: open_envelope(
            NATIVE, NATIVE.sign_cms(m, alice.sign_cert, alice.sign_key), bob.enc_cert, alice.sign_cert, bob.dec_key))
    print(json.dumps(result, indent=2))
    sys.exit(1 if any(r["flips_that_opened"] for r in result.values()) else 0)


if __name__ == "__main__":
    main()
