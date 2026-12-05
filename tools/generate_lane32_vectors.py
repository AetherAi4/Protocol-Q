"""Generate Lane 32's public fixed vectors. Run once; the output is committed and never regenerated.

    python tools/generate_lane32_vectors.py --openssl PATH --sha256 DIGEST

Writes fixtures/protocol-q-slh192-v1/, fixtures/protocol-q-slh192-v2/, fixtures/protocol-q-psk-v2/
and fixtures/psk-layer-kat.json. Unlike the earlier fixtures, each envelope vector publishes the
recipient's private key (a test key, named as one) so any implementation can open it and compare
the recovered bytes, not only check the signature. The sender's private key is discarded.

The key-layer answers are computed here straight from the format in PROFILE-v2.md with the
`cryptography` primitives, not by calling protocol_q.psk, and then opened by protocol_q.psk.
"""
import argparse
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from protocol_q import identity  # noqa: E402
from protocol_q.backend import OpenSSLBackend  # noqa: E402
from protocol_q.delivery import deliver_file, identify  # noqa: E402
from protocol_q.provider import Provider  # noqa: E402
from protocol_q.psk import unwrap  # noqa: E402
from native_helpers import Party  # noqa: E402

PAYLOAD = b"Protocol-Q public fixed vector, Lane 32.\nAnyone may open this with the published test key.\n"
WARNING = ("PUBLISHED TEST KEYS. Every private key and pre-shared key in this folder is public. "
           "Never use them for anything but this vector.")
LABEL = b"protocol-q pre-shared key layer v1\x00"   # PROFILE-v2.md, "Pre-shared key layer"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def envelope_vector(provider, name, suite, layout, psk=None):
    destination = ROOT / "fixtures" / name
    destination.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="lane32-vector-") as tmp:
        tmp = Path(tmp)
        alice = Party(tmp / "alice", "alice", "openssl", provider, suite)
        bob = Party(tmp / "bob", "bob", "openssl", provider, suite)
        clear, wire = tmp / "clear", tmp / "wire"
        clear.write_bytes(PAYLOAD)
        files = {"envelope": "envelope.der", "sender_cert": "sender-cert.pem", "recipient_cert": "recipient-cert.pem",
                 "recipient_key": "recipient-key.TEST-ONLY.pem"}
        key = None
        if psk is not None:
            (destination / "psk.TEST-ONLY.bin").write_bytes(psk)
            files["psk"] = "psk.TEST-ONLY.bin"
            key = psk
        deliver_file(OpenSSLBackend(provider), "seal", clear, wire, bob.enc_cert, alice.sign_cert, alice.sign_key,
                     sender_sha256=alice.sign_pin, recipient_sha256=bob.enc_pin, profile=layout, suite=suite, psk=key)
        shutil.copyfile(wire, destination / files["envelope"])
        shutil.copyfile(alice.sign_cert, destination / files["sender_cert"])
        shutil.copyfile(bob.enc_cert, destination / files["recipient_cert"])
        shutil.copyfile(bob.dec_key, destination / files["recipient_key"])
        # Recovery check from the committed files only.
        out = tmp / "out"
        deliver_file(OpenSSLBackend(provider), "open", destination / files["envelope"], out,
                     destination / files["recipient_cert"], destination / files["sender_cert"],
                     destination / files["recipient_key"], sender_sha256=alice.sign_pin,
                     recipient_sha256=bob.enc_pin, profile=layout, min_suite=suite, psk=key)
        assert out.read_bytes() == PAYLOAD
        pins = (alice.sign_pin, bob.enc_pin)
    # The temporary folder, with the sender's private key, is gone at this point.
    wire = (destination / files["envelope"]).read_bytes()
    assert identify(wire, v2=layout == "v2") == suite
    manifest = {
        "kind": "envelope",
        "profile": "protocol-q",
        "suite": suite,
        "layout": "v2-psk" if psk is not None else layout,
        "warning": WARNING,
        "payload_hex": PAYLOAD.hex(),
        "payload_sha256": sha(PAYLOAD),
        "sender_pin": pins[0],
        "recipient_pin": pins[1],
        "files": files,
        "sha256": {k: sha((destination / v).read_bytes()) for k, v in files.items()},
        "generator_openssl": provider.version,
        "generator_openssl_sha256": provider.sha256,
        "scope": "Generated public fixture (Lane 32). Open it with the published recipient key and compare "
                 "the recovered bytes to payload_hex. The sender's private key was discarded.",
    }
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def layer(key, data, salt, nonce, sender_pin, recipient_pin):
    info = LABEL + sender_pin + recipient_pin
    aes = HKDF(hashes.SHA256(), 32, salt, info).derive(key)
    return salt + nonce + AESGCM(aes).encrypt(nonce, data, info)


def kat():
    s_pin, r_pin = hashlib.sha256(b"sender").digest(), hashlib.sha256(b"recipient").digest()
    base = {"key": bytes(range(32)), "salt": bytes(range(0x20, 0x40)), "nonce": bytes(range(0x40, 0x4c)),
            "sender_pin": s_pin, "recipient_pin": r_pin}
    specs = [
        ("empty-file", {"plaintext": b""}),
        ("short", {"plaintext": b"Protocol-Q"}),
        ("max-key-1024", {"key": bytes((i * 31 + 7) % 256 for i in range(1024)), "plaintext": b"Protocol-Q"}),
        ("binary-4096", {"plaintext": bytes((i * 7) % 256 for i in range(4096))}),
        ("pins-swapped", {"sender_pin": r_pin, "recipient_pin": s_pin, "plaintext": b"Protocol-Q"}),
    ]
    cases = []
    for name, override in specs:
        c = {**base, **override}
        out = layer(c["key"], c["plaintext"], c["salt"], c["nonce"], c["sender_pin"], c["recipient_pin"])
        assert unwrap(c["key"], out, c["sender_pin"], c["recipient_pin"]) == c["plaintext"]
        cases.append({"name": name, **{k: v.hex() for k, v in c.items()}, "layer": out.hex()})
    doc = {"kind": "psk-layer-kat",
           "format": "PROFILE-v2.md, Pre-shared key layer: layer = salt(32) || nonce(12) || AES-256-GCM(key, file, "
                     "aad=info) || tag(16), key = HKDF-SHA-256(psk, salt, info, 32), info = "
                     "'protocol-q pre-shared key layer v1' || 0x00 || sender_pin || recipient_pin",
           "warning": "Fixed salt and nonce are for this known-answer test only. Protocol-Q draws both fresh.",
           "cases": cases}
    path = ROOT / "fixtures" / "psk-layer-kat.json"
    if path.exists():
        raise SystemExit(f"{path} exists; vectors are generated once")
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    return len(cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    provider = Provider(args.openssl, args.sha256)
    identity.use_provider(provider)
    print(json.dumps(envelope_vector(provider, "protocol-q-slh192-v1", "slh192", "v1"))[:200])
    print(json.dumps(envelope_vector(provider, "protocol-q-slh192-v2", "slh192", "v2"))[:200])
    print(json.dumps(envelope_vector(provider, "protocol-q-psk-v2", "v1", "v2",
                                     psk=bytes.fromhex("5a" * 16 + "a5" * 16)))[:200])
    print("psk-layer-kat cases:", kat())
