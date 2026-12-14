# Password-protected keys and password verification

These Python APIs are opt-in. Existing keygen commands, DPAPI records, suite defaults,
delivery formats and certificate pins are unchanged. The new local record format is
a preview. Use disposable fixtures until the storage path has been qualified on your
platform.

## Create an identity

Use a trusted private directory and a new output path. In this example
`read_password` is an application callback that returns exact password bytes from
a secure prompt or secret store. Do not send passwords as command-line arguments.

```python
from pathlib import Path
from protocol_q import keys

path = Path("alice.pq")
pin = keys.create_identity("alice", path, read_password(), suite="v1")
alice = keys.PasswordIdentity(path, pin, read_password)
with Path("alice.pem").open("xb") as public:
    public.write(alice.public_bundle())
```

Save the returned SHA-256 pin separately in trusted configuration. Keep a backup of
the encrypted record and a secure recovery plan for the password. There is no
password reset for an encrypted record. The record includes both private keys and
their public bundle. Reopen it with the original pin to recover the public bundle.
Only the public PEM is intended for exchange. Confirm the [peer leaf pins](sdk.md)
independently. Neither the encrypted record pin nor a password authenticates a peer.

Pass `alice` as the signing key to a pinned channel's `seal_bytes` or `seal_file`
with `NativeBackend()`. On the receiving side use the recipient's own
`PasswordIdentity` as the decryption key. Both native suites, v1 and cnsa2, work
with either delivery layout. Protected identities refuse the OpenSSL command-line
backend and slh192. The callback runs on each unlock. Private material exists in
process memory and Python cannot guarantee erasure.

## Store an optional v2 PSK

```python
secret = keys.generate_psk()
path = Path("shared.pq")
pin = keys.store_psk(secret, path, read_password())
shared = keys.PasswordPSK(path, pin, read_password)
```

Transfer the PSK through a separate authenticated confidential channel. The other
party stores those exact bytes locally with its own password and record pin.
Use `psk=shared` on v2 seal and open. Generating a new secret at the receiver
produces a different key. Existing PSKs of 32–1024 bytes are accepted.

## Store a password verifier

```python
from protocol_q import passwords

verifier = passwords.hash_password(read_password())
matches = passwords.verify_password(read_password(), verifier)
```

Store the returned PHC string with the account. Verification returns False for a
mismatch. Unsupported formats or costs and invalid password inputs raise
`PasswordRefused`. Apply rate limits in the calling service. The verifier cannot
recover a password or unlock a key record. Never use it as a PSK.

All three APIs accept 1–1024 exact password bytes without normalization or
trimming. This bound limits inputs. It is not a password strength policy. Use a
strong unique password and choose a consistent text encoding in the application.

## Format and limits

- Each identity uses a new 64-byte random root. HKDF-SHA-512 uses the salt
  `Protocol-Q/keygen/v1` followed by a zero octet. The ASCII info is
  `delivery/{suite}/sign/{signature_oid}` for the 32-byte ML-DSA seed and
  `delivery/{suite}/decrypt/{kem_oid}` for the 64-byte ML-KEM seed. PSKs use a
  separate random root and `delivery/v2/psk` for 32 bytes. No root is saved.
  See [RFC 5869 section 3.2](https://www.rfc-editor.org/rfc/rfc5869#section-3.2).
- Argon2id version 19 uses 65536 KiB, three passes, four lanes, a fresh 16-byte
  salt and 32-byte output. This is the second profile in
  [RFC 9106 section 4](https://www.rfc-editor.org/rfc/rfc9106#section-4).
  Password verifiers use PHC encoding with no associated data. Encryption keys
  use Argon2 associated data equal to the record prefix and purpose.
- The binary header contains ASCII `Protocol-Q/password/v1`, one zero octet,
  ASCII I for identity or P for PSK, the salt and a fresh 12-byte nonce. AES-256-GCM
  authenticates that entire header and appends its 16-byte tag to the ciphertext.
  Identity plaintext contains a four-byte big-endian public-bundle length, the
  public PEM bundle and two PKCS#8 PEM blocks. PSK plaintext is the exact secret.
- Writes verify recovery before publishing a new record without replacement.
  Reads cap records at 256 KiB and check the externally held digest and purpose
  before requesting the password. A wrong password or altered authenticated
  content fails closed. The SDK reports these as `InputRefused` and path I/O
  failures as `StorageRefused`.
