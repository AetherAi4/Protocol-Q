# Replay-safe operator authentication

Use `protocol_q.operator_auth` as an opt-in second factor for a trusted local
application. Select the operator from an authenticated account, check the
operator's permission for the requested action and construct the operation
in trusted application code. A time-based code proves possession of a seed.
It does not sign the transaction, prevent phishing or establish permission
to use a particular signing key.

The gate covers only calls made through `ReplayStore.run`. Keep direct access
to underlying keys, SDK calls, enrollment and revocation inside the trusted
application. There is no change to CLI or SDK defaults, delivery profiles,
certificate pins or detached signature formats.

## Enrollment

The [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) profile uses the
Unix epoch, 30-second steps, HMAC-SHA-256, eight decimal digits and the current
step only by default. Explicit alternatives are SHA-1 for compatibility,
SHA-512, six digits and one previous step. Never accept a future step. Configure
the authenticator and verifier identically. Supply exact seed bytes of length
20 for sha1, 32 for sha256 or 64 for sha512. Preserve leading zeros in codes.

Use an owner-controlled local directory with restrictive permissions and a
filesystem supporting SQLite locks and hard links. Create the store once for
all operators and all operations sharing a verifier. Persist its random
`store_id` independently in trusted application configuration. The following
example assumes the application provides secure provisioning, secret input
and policy persistence functions.

```python
from pathlib import Path
from protocol_q import operator_auth as auth

db = Path("operator-state.sqlite").absolute()
store = auth.ReplayStore.create(db)  # once, never as a missing-file fallback
save_store_id(store.store_id)

seed = auth.generate_seed()
record = Path("alice.factor").absolute()
pin = auth.store_password_seed(seed, record, get_storage_password())
save_factor_pin("alice", pin)
provision_authenticator_securely(seed, algorithm="sha256", digits=8, period=30)
del seed
alice = auth.Operator("alice", auth.PasswordSeed(record, pin, get_storage_password))
store.enroll(alice, read_code())  # consumes this first code
```

Never print, log or pass a seed, password or code as a command-line argument.
Provision each authenticator with a new seed. Do not reuse PSKs or identity
key material. The callback returns the raw seed in memory. Python cannot
guarantee erasure. Use the [password](password-keys.md) record or the
[PKCS#11](token-custody.md) alternatives `store_token_seed(seed, path, token)`
and `TokenSeed(path, pin, token)`. Both use a separate record purpose, O.
TokenSeed.rewrap preserves the factor across a change of protecting key.
Keep the same replay store, operator name and policy when rewrapping.
The record pin is distinct from the store ID and peer certificate pins.

## Gate an operation

After restarting, reopen the existing authority using the saved ID. Load the
factor using its separately saved digest. Wait for a new code after enrollment.

```python
store = auth.ReplayStore(db, load_store_id())
alice = auth.Operator("alice", auth.PasswordSeed(
    record, load_factor_pin("alice"), get_storage_password))

def sign_release():
    # Use the latest trusted signer history and the application's pinned policy.
    history.current(policy).sign_file(source, output, signing_key)

store.run(alice, read_code(), sign_release)
```

Use the same gate for a protected SDK operation by passing a zero-argument
callable. The callback result is returned directly. Never call the operation
while constructing its argument. No reusable authentication ticket is issued.

- The application supplies the policy, clock environment, seed provider and
  operation. The request supplies only the code. The verifier accepts exactly
  six or eight ASCII digits as configured, with no whitespace normalization.
- Setting `allow_previous=True` allows one previous interval for delayed entry.
  A step at or below the last accepted step is spent across all actions.
  An adjacent code collision is refused. Clock rollback below the most recently
  observed verification step is refused until time catches up.
- Five malformed, mismatched or replayed login codes in one server step block
  further attempts for that operator until the next step. Attempts persist
  across restarts. Apply additional application throttling before calling the
  verifier, especially around administrative enrollment and expensive secret
  providers. Never expose enrollment to unauthenticated callers.
- A preliminary read can refuse before unlocking the factor. Verification
  resamples time and checks the authenticated operator row under a SQLite
  write lock. It commits the accepted step before invoking the operation.
  Crashes, lost acknowledgements and downstream errors can spend a code
  without completing the operation. Reconcile the outcome before retrying.
  Authentication does not guarantee exactly-once business effects.
- `OperatorRefused` covers authentication refusals. `ReplayStateRefused` is a
  subclass for state failures. Return a generic denial to untrusted callers.
  A refusal never invokes the protected operation. Failed attempt accounting
  can still write to the database. The operation's own errors propagate.

## Revocation and state loss

Use the trusted administrative call `store.revoke("alice")` to disable the
factor even when the original seed is unavailable. The database retains a
domain-separated seed digest to prevent re-enrollment under another name.
Provision a fresh seed and confirm a fresh code for replacement. Revocation
cannot cancel an operation that has already passed the gate.

The database contains seed digests, operator names, counters and authentication
tags. It stores neither seed bytes nor submitted codes. Treat it as sensitive
state. Keep one current authority on one host and protect it from replacement,
copying and rollback. An old intact snapshot or a fork of the database can
undo replay history. The store ID and row MAC do not provide an external
monotonic counter. Do not share independent copies between hosts. On loss of
authoritative state, stop accepting the affected factors and re-enroll with
fresh seeds under a newly provisioned authority. Never silently reset counters.
