"""Run independent native exchanges through installed Atlas and Predator release entry points."""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from zipfile import ZipFile, ZipInfo

from aether_atlas.crypto.asym import gen_keypair, make_ed25519_signer
from aether_atlas.defensive_capabilities.contracts import json_bytes, sha256_digest
from aether_atlas.delivery.package import OPERATION, PACKAGE, POLICY, seal_package
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from protocol_q.comparison import PRIMARY, Provider, _identities
from protocol_q.delivery import deliver_file


def run(args, folder, expected=0):
    p = subprocess.run(args, cwd=folder, capture_output=True, timeout=90)
    if p.returncode != expected:
        raise RuntimeError(f"{Path(args[0]).name} returned {p.returncode}: {p.stderr.decode(errors='replace')[:700]}")
    return p


def execute(args, d):
    provider = Provider(args.openssl, args.sha256)
    signer, sender, recipient_key, recipient = _identities(provider, PRIMARY, d)
    java = ["java", "-Xmx256m", "-cp", args.classpath, "CmsPeer"]
    def peer(op, source, output, expected=0):
        key = signer if op == "seal" else recipient_key
        return run([*java, op, recipient, sender, key, source, output], d, expected)
    target, package, policy_path, atlas_key = [d / n for n in ("release.zip", "package.json", "policy.json", "atlas.pub")]
    members = {"component-a": b"synthetic fixture A", "component-b": b"synthetic fixture B"}
    with ZipFile(target, "w") as z:
        for name, data in members.items():
            z.writestr(ZipInfo(name, (2026, 1, 1, 0, 0, 0)), data)
    audience, expires = "fixture-tenant", int(time.time()) + 1800
    policy = {"schema": POLICY, "audience": audience, "evidence_kind": "synthetic",
              "expires_at": expires, "max_archive_bytes": 4096, "revoked_revisions": []}
    policy_path.write_bytes(json_bytes(policy))
    peers_path = d / "peer-policy.json"
    def cert_pin(path):
        return sha256_digest(x509.load_pem_x509_certificate(path.read_bytes()).public_bytes(Encoding.DER))
    peers = {"schema":"atlas.delivery-peers/v1","audience":audience,"expires_at":expires,
             "sender_sha256":cert_pin(sender),"recipient_sha256":cert_pin(recipient)}
    peers_path.write_bytes(json_bytes(peers))
    priv, pub = gen_keypair()
    atlas_key.write_bytes(pub)
    revision = sha256_digest(b"interop revision")
    manifest = {"schema": PACKAGE, "operation": OPERATION, "audience": audience, "evidence_kind": "synthetic",
                "capability_id": "interop", "capability_revision": revision,
                "source_verifier": sha256_digest(b"fixture verifier"), "trust_receipt": sha256_digest(b"fixture trust"),
                "expected_files": {k: sha256_digest(v) for k,v in members.items()},
                "expires_at": expires, "max_archive_bytes": 4096}
    package.write_bytes(seal_package(manifest, make_ed25519_signer(priv)))
    auth = ["--key", atlas_key, "--policy", policy_path, "--target", target]
    plan = json.loads(run([args.atlas, "plan", package, *auth], d).stdout)["plan_digest"]
    flags = [*auth, "--peers", peers_path, "--approve-plan", plan, "--openssl", provider.path, "--sha256", provider.sha256,
             "--sender-cert", sender, "--recipient-cert", recipient]
    def transfer(cli, op, src, dst, expected=0):
        p = run([*cli, op, src, dst, *flags, "--transport-key", signer if op=="deliver" else recipient_key],
                d, expected)
        if expected:
            assert not dst.exists() and not p.stdout
            return json.loads(p.stderr)["reason"]
        return json.loads(p.stdout)
    a, p = [args.atlas], [args.predator, "ship"]
    native, bc = d / "native.der", d / "bc.der"
    rows = [transfer(p, "deliver", package, native)]
    peer("open", native, d / "bc-open")
    assert (d / "bc-open").read_bytes() == package.read_bytes()
    peer("seal", package, bc)
    rows.append(transfer(a, "receive", bc, d / "atlas-open"))
    assert (d / "atlas-open").read_bytes() == package.read_bytes()
    # Also exercise the opposite product entry points.
    rows.append(transfer(a, "deliver", package, d / "atlas.der"))
    rows.append(transfer(p, "receive", d / "atlas.der", d / "ship-open"))
    assert (d / "ship-open").read_bytes() == package.read_bytes()
    assert len({row["result_digest"] for row in rows}) == 1
    def corrupt(data):
        return data[:-1] + bytes([data[-1] ^ 1])
    refusals = {}
    for label, wire in (("native_to_bc",native),("bc_to_atlas",bc)):
        clean_inner = provider.run(["cms","-verify","-binary","-inform","DER","-nointern","-certfile",sender,"-noverify"],wire.read_bytes())
        resigned = provider.run(["cms","-sign","-binary","-nodetach","-nocerts","-outform","DER",
                                 "-signer",sender,"-inkey",signer],corrupt(clean_inner))
        for fault, damaged in (("bad_signature",corrupt(wire.read_bytes())),("resigned_bad_tag",resigned)):
            bad = d / "bad.der"
            bad.write_bytes(damaged)
            output = d / "refused"
            if wire == native:
                result = peer("open", bad, output, expected=1)
                assert not output.exists() and not result.stdout
                reason = "BC refused"
            else:
                reason = transfer(a, "receive", bad, output, expected=2)
            refusals[label + "_" + fault] = reason
    for label, update in (("revoked",{"revoked_revisions":[revision]}),("expired",{"expires_at":1}),
                          ("audience",{"audience":"another-tenant"})):
        policy_path.write_bytes(json_bytes({**policy, **update}))
        peers_path.write_bytes(json_bytes({**peers,"audience":update.get("audience",audience)}))
        refusals[label] = transfer(p,"receive",bc,d/"refused",expected=2)
    assert [refusals[k] for k in ("revoked","expired","audience")] == ["REVISION_REVOKED","STALE_LOCAL_POLICY","AUDIENCE_MISMATCH"]
    policy_path.write_bytes(json_bytes(policy))
    for label, update, reason in (
            ("peer_key_rotated",{"recipient_sha256":sha256_digest(b"rotated")},"PEER_CERTIFICATE_MISMATCH"),
            ("peer_trust_expired",{"expires_at":1},"STALE_PEER_POLICY"),
            ("peer_audience",{"audience":"other-tenant"},"PEER_POLICY_SCOPE_MISMATCH")):
        peers_path.write_bytes(json_bytes({**peers,**update}))
        refusals[label] = transfer(p,"receive",bc,d/"refused",expected=2)
        assert refusals[label] == reason
    peers_path.write_bytes(json_bytes(peers))
    transfer(a,"receive",bc,d/"existing-refusal")
    duplicate = run([args.atlas,"receive",bc,d/"existing-refusal",*flags,"--transport-key",recipient_key],d,2)
    assert not duplicate.stdout and (d/"existing-refusal").read_bytes() == package.read_bytes()
    duplicate_reason = json.loads(duplicate.stderr)["reason"]
    assert duplicate_reason == "DELIVERY_OUTPUT_EXISTS"
    plan_index = flags.index("--approve-plan") + 1
    flags[plan_index] = sha256_digest(b"unapproved plan")
    refusals["stale_plan"] = transfer(a,"receive",bc,d/"refused",expected=2)
    assert refusals["stale_plan"] == "STALE_OR_UNAPPROVED_PLAN"
    flags[plan_index] = plan
    atlas_key.write_bytes(gen_keypair()[1])
    refusals["wrong_package_authority"] = transfer(p,"receive",bc,d/"refused",expected=2)
    assert refusals["wrong_package_authority"] == "INVALID_SIGNATURE"
    # Independently exercise the ZIP bytes themselves at the transport layer.
    zip_wires = {}
    for producer in ("native","bc"):
        wire, restored = d/(producer+"-zip.der"), d/(producer+"-restored.zip")
        if producer == "native":
            deliver_file(provider,"seal",target,wire,recipient,sender,signer)
            peer("open",wire,restored)
        else:
            peer("seal",target,wire)
            deliver_file(provider,"open",wire,restored,recipient,sender,recipient_key)
        assert restored.read_bytes() == target.read_bytes()
        zip_wires[producer] = {"wire":sha256_digest(wire.read_bytes()),"recovered":sha256_digest(restored.read_bytes())}
    return {"scope":"generated fixture; enrolled laptop and nominated historical ZIP untested",
            "provider":provider.version,"openssl_sha256":provider.sha256,
            "classpath_sha256":{Path(j).name:hashlib.sha256(Path(j).read_bytes()).hexdigest()
                                for j in args.classpath.split(os.pathsep) if Path(j).is_file()},
            "bc_peer_source_sha256":hashlib.sha256(Path(__file__).with_name("CmsPeer.java").read_bytes()).hexdigest(),
            "package":sha256_digest(package.read_bytes()),"target":sha256_digest(target.read_bytes()),
            "native_to_bc_exact":True,"bc_to_atlas_exact":True,"product_receipts":rows,
            "refusals_without_output":refusals,"duplicate_preserved_existing_bytes":duplicate_reason,
            "zip_exchanges":zip_wires}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("openssl","atlas","predator"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--classpath",required=True,help="Absolute BC JAR and compiled peer paths")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(execute(args,Path(folder)),indent=2))
