# PKCS#11 custody preview

Use this opt-in Python API to protect native v1 or cnsa2 identity bundles and
v2 pre-shared keys at rest. Each record has its own random data key. An
application-selected PKCS#11 AES key protects that data key. **The host
recovers the data key and private material in memory.** ML-DSA signing and
ML-KEM decapsulation run in the native Python backend. Python cannot guarantee
erasure of all copies.

Only a software token on Linux has been exercised. The default policy requires
a slot reporting the PKCS#11 hardware flag. That flag is a provider assertion.
It cannot establish hardware provenance, device isolation or certification.
Do not rely on this preview for device-resident PQ operations.

## Configure a disposable provider

Install the optional dependency with `python -m pip install ".[token]"`.
Use an isolated process, a trusted module installation and owner-controlled
configuration, record and backup directories. The native module runs with
process privileges. Protect its dependencies, search paths and configuration.
A digest check on the module file cannot secure a writable loader environment.
Restart the process after a module update and confirm the new binary pin
independently.

Provision a dedicated lab AES key outside the SDK. The SDK only opens read-only
user sessions. It never initializes, creates, deletes or changes token objects.
The selection and policy checks require all of the following.

- An absolute module path and its approved SHA-256, the exact token serial as
  returned by python-pkcs11 (1–16 bytes) and a unique 16–32 byte CKA_ID.
  Keep these in trusted configuration. Never derive selectors from a record.
  Serial and ID are selectors. Restrict reprovisioning and ID reuse separately.
- One locally generated AES-256 secret key with CKM_AES_KEY_GEN. Set TOKEN,
  PRIVATE, SENSITIVE, ALWAYS_SENSITIVE, LOCAL, NEVER_EXTRACTABLE, ENCRYPT and
  DECRYPT. Require EXTRACTABLE, MODIFIABLE, COPYABLE, WRAP, UNWRAP, DERIVE,
  SIGN and VERIFY to be false. The module must report the requested attributes.
  AES-GCM encryption of the data key uses CKM_AES_GCM with 12-byte random
  nonces, associated data and a 128-bit tag. Reserve the key for this use.
- An initialized token with user login required and a callback supplying a
  nonempty user PIN string. No security officer login, automatic retry or
  alternate provider. Low retry count, final try, locked or change-required
  status stops login. Handle recovery with the token administrator.
- Serialize operations. The adapter refuses concurrent or nested token calls.
  Avoid sharing the PKCS#11 login with other clients in the same process.
  Native module stalls and faults require host-level supervision.

## Protect and use a record

```python
from getpass import getpass
from pathlib import Path
from protocol_q import keys, token_custody as tc
from protocol_q.native import NativeBackend

token = tc.TokenKey(Path(approved_module), approved_sha256, serial_bytes,
                    key_id_bytes, get_pin=lambda: getpass("Lab token PIN: "))
path = Path("alice.token")
record_pin = tc.create_identity("alice", path, token, suite="cnsa2")
alice = tc.TokenIdentity(path, record_pin, token)
public_bundle = alice.public_bundle()

secret_path = Path("shared.token")
secret_pin = tc.store_psk(keys.generate_psk(), secret_path, token)
layer = tc.TokenPSK(secret_path, secret_pin, token)
# Use a separately enrolled v2 channel with these exact peer certificate pins.
wire = channel.seal_bytes(NativeBackend(), payload, alice, suite="cnsa2", psk=layer)
```

Confirm both public leaf pins independently as in the [SDK guide](sdk.md).
The other peer needs the same PSK bytes through an approved exchange. Each
endpoint can store them under its own token. Pass the recipient TokenIdentity
to open_bytes or open_file. The signing role also works with
[detached signatures](detached-signatures.md). No new CLI delivery default
or unpinned entry point is introduced.

Keep returned record SHA-256 values separately in trusted, current configuration.
A record pin is neither a peer certificate pin nor rollback protection by itself.
Use a fresh path for every write. For an existing native identity, call
`tc.migrate_identity(private_path, public_path, output, token)`. The two source
files remain untouched. The record includes both private keys and their public
bundle. Recheck the public bundle and perform a disposable round trip before
retiring a source.

To change the protecting key, call `ref.rewrap(new_path, target_token)` on either
record type while both keys are available. The new record uses fresh randomness
and gets a new digest. The slot policy must stay the same. Verify the replacement
and atomically advance the trusted record reference before retiring anything.
An old record remains usable with its old token and pin. If all copies of the
protecting token key are lost there is no recovery from an encrypted file alone.
Plan an authorized second protected copy or provider backup ahead of time.

## Record format

The prefix is ASCII `Protocol-Q/PKCS11/v1`, NUL, purpose (I or P), slot policy
(H or T), then SHA-256 of the one-byte serial length, serial and key ID concatenated.
The header adds a random 12-byte nonce. The token encrypts a random 32-byte
data key with the header as AAD and returns 48 bytes including tag. The host
appends a second random 12-byte nonce. All bytes so far are AAD for AES-256-GCM
over the payload. The payload is either exact PSK bytes or the four-byte
big-endian public bundle length, public bundle and private bundle. Both
layers are checked before publication. Reads check the independent record
pin, expected prefix and bounds before login. The host-specific module
digest stays in local policy so different approved binaries can address the
same token on different hosts.

## Replay with software only

The opt-in tests initialize a new temporary file store using pinned Debian 13
amd64 SoftHSM 2.6.1-3 binaries. Set PROTOCOL_Q_SOFTHSM to the absolute path
of libsofthsm2.so and PROTOCOL_Q_SOFTHSM_UTIL to softhsm2-util. Install the
token and test extras, then run `python -m pytest -q -rs tests/test_token_custody.py`.
The fixture checks both executable digests before initialization. It never
targets a configured existing token. Software slots require explicit
`policy=tc.SlotPolicy.SOFTWARE_TEST` and cannot satisfy the default policy.

## Two-host rehearsal

Use a dedicated disposable lab token and matching AES key. Run from the
checkout in a terminal. Both commands prompt for a user PIN without echo.
The process reuses that input only for the current rehearsal. The OS-specific
module and digest must be approved separately on each host.

```sh
python -m tools.check_token_custody prepare exchange.json \
  --module "$MODULE" --module-sha256 "$MODULE_SHA256" \
  --serial-hex "$SERIAL_HEX" --id-hex "$ID_HEX"
```

Transfer the disposable file and independently confirm the printed
fixture_sha256 on the second host. Use the same token and key there.

```sh
python -m tools.check_token_custody verify exchange.json --expect "$FIXTURE_SHA256" \
  --module "$MODULE" --module-sha256 "$MODULE_SHA256" \
  --serial-hex "$SERIAL_HEX" --id-hex "$ID_HEX"
```

The file contains two protected identities, a protected PSK, a cnsa2 v2
envelope and an expected payload digest. Retain the two phase receipts
with matching fixture digest. Verify refusal on a missing device and a wrong
record digest. For software rehearsals add `--software-test` on both sides.
Neither mode attests hardware. Keep an independent record of device model,
firmware, provisioning controls and operator verification for any physical run.
