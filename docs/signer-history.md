# Rotation and historical verification

Use `protocol_q.history.SignerHistory` to authorize one detached signer at a
time for one purpose and one exact suite. This opt-in layer covers the
[Q05 content and manifest APIs](detached-signatures.md). It leaves delivery
channels, encryption keys, PSKs, CLI defaults and existing receipts unchanged.

## Trust and persistence

A trusted application owns enrollment, observed receipts and revocation. Its
**latest authenticated snapshot digest** is required on reload. Store the digest
in a separate rollback-resistant policy store under the expected application,
purpose and suite. Never accept a digest supplied alongside an incoming history.
An attacker who can change the trusted digest can invent an entire history.
There is no built-in distributed log, time service or persistent monotonic counter.

Use one writer or serialize changes with compare-and-swap against the previous
digest. Write each immutable snapshot to a new path, confirm it reads back with
the intended digest and previous prefix, then advance the trusted pointer. If
the pointer update loses a race, reload and reconsider the change. Treat lost,
stale or unavailable authoritative state as a refusal. Do not fall back to an old
copy or initialize a fresh history automatically. When feasible retain a previous
trusted snapshot to detect replacement of an established prefix.

## Example

Both policies below come from the application. Each pins a separately confirmed
signing certificate. Keep stable copies of the public certificates, input bytes,
receipts and any manifest artifacts for historical checks.

```python
from pathlib import Path
from protocol_q.history import SignerHistory
from protocol_q.sdk import Peer
from protocol_q.signatures import SignaturePolicy

old = SignaturePolicy(Peer(Path("old.pem"), old_pin), "build.release", "v1")
new = SignaturePolicy(Peer(Path("new.pem"), new_pin), "build.release", "v1")

# Trusted enrollment and first observation, using the exact received receipt.
initial = SignerHistory.start(old)
observed = initial.observe_bytes(old, payload, wire)
observed.save(Path("observed.json"))
# Commit observed.sha256 in trusted policy before depending on this observation.

# Later, load with the independently maintained checkpoint.
prior = SignerHistory.load(Path("observed.json"), expected_sha256)
changed = prior.rotate(new).revoke(old_pin)
changed.save(Path("rotated.json"))
checked = SignerHistory.load(Path("rotated.json"), changed.sha256, previous=prior)
# Advance the trusted checkpoint from prior.sha256 to checked.sha256.

audit = checked.historical_bytes(old, payload, wire)
assert audit.signer_status == "revoked"
assert audit.observed_at_event == 2

# A current decision requires a separate check against the latest state.
verified = checked.current(new).verify_bytes(new_payload, new_wire)
```

Use `current(policy)` immediately before each sign or verify operation while
holding a consistent policy snapshot. It returns the original Q05 policy. A
cached policy or an old snapshot cannot see later revocations. Calling Q05
directly performs no history check. Enforce this boundary in the application.
For file signing, `history.current(policy).sign_file(source, output, key)` refuses
an inactive signer before opening the key or creating the output.

- `rotate` validates the replacement leaf against its pin and algorithm. It retires
  the previous signer and rejects all prior certificate and public-key fingerprints,
  including a new certificate for the same key. Scope changes require a separate
  policy decision. Possession of the replacement private key is checked at signing.
- `revoke` accepts active or retired leaf fingerprints. Revoking the active signer
  leaves no current authority until a fresh rotation. Earlier keys stay inactive.
- `observe_bytes`, `observe_file` and `observe_manifest` verify a receipt while its
  signer is active and return a new history. Each exact receipt can be recorded
  once. Use the matching `historical_*` method with the same arguments for audit.
  These methods reverify the signature and inputs, including the full artifact
  set for a manifest. They require an observation of that exact receipt under
  the same signer. A fresh signature over identical bytes does not inherit it.
- The result records the one-based observation event, present signer status,
  verified receipt and snapshot digest. It establishes local observation order
  only. It cannot date a signature, rule out an earlier compromise or authorize
  a new release. A revoked signer stays marked revoked even for prior evidence.

Snapshots encode canonical ASCII JSON with schema `protocol-q/signer-history/v1`,
purpose, suite and ordered events. Events are arrays containing an action,
lowercase DER certificate SHA-256 and, for activate or observe, the SHA-256 of
DER SubjectPublicKeyInfo or exact receipt bytes respectively. The limit is 4,096
events, reserving one revocation slot per unrevoked signer. Plan an authenticated
policy transition before exhaustion. Preserve the old history for audit. There is
no automatic compaction or cross-history key reuse detection.

Malformed snapshots, disallowed transitions and failed policy checks raise
`SignatureRefused`. I/O failures and destination collisions raise `StorageRefused`.
