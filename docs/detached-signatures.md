# Detached signatures and manifest receipts

Use a detached signature when the recipient needs to verify content without
opening a delivery envelope. This preview signs with ML-DSA-65 for suite v1
and ML-DSA-87 for cnsa2. Existing CMS profiles and Lane 32 hybrid evidence
signatures keep their own formats. The detached API does not support slh192.

## Pinned policy

Both sides configure the expected signing leaf, its independently confirmed DER
SHA-256, the exact application purpose and the suite. Never take these choices
from an incoming receipt. Use distinct purposes for decisions such as approving
a package and attesting to a test run. The caller decides which signer is
authorized for each purpose.

```python
from pathlib import Path
from protocol_q.sdk import Peer
from protocol_q.signatures import SignaturePolicy, manifest_bytes

author = Peer(Path("author-sign.pem"), confirmed_signing_pin)
policy = SignaturePolicy(author, "package.release", suite="v1")
source = Path("bundle.zip")
receipt = Path("bundle.sig.json")

# On the signing side only
policy.sign_file(source, receipt, signing_key)

# On the checking side, using the local policy and downloaded bytes
verified = policy.verify_file(source, receipt)
```

Use one PKCS#8 signing key path or a [password](password-keys.md), [PKCS#11](token-custody.md) or
[Windows DPAPI](windows-custody.md) identity reference. A public certificate
alone suffices for verification. The bytes API uses
`wire = policy.sign_bytes(data, signing_key)` and
`policy.verify_bytes(data, wire)`. File and bytes methods sign the same content
and do not bind its filename. File inputs are streamed in 128 KiB chunks.

## Verify a set of artifacts

Use logical labels and supply the expected set of artifacts from the application.
Each value is immutable bytes or a locally selected Path. The API never opens
a path from untrusted metadata.

```python
artifacts = {"bundle.zip": Path("download.zip"), "notes.txt": b"release notes\n"}
manifest = manifest_bytes(artifacts)
wire = policy.sign_manifest(manifest, artifacts, signing_key,
                            output=Path("release.receipt.json"))
verified = policy.verify_manifest(manifest, artifacts, wire)
```

Transport the exact manifest bytes and receipt separately from the artifacts.
The verifier can also pass Path objects for the manifest and receipt. Signing
reconstructs the manifest before using the private key. Verification checks the
manifest signature first, then reconstructs the complete manifest before returning.
Extra, missing, renamed and changed artifacts all fail. A signature on the same
manifest bytes under the ordinary content API cannot authorize an artifact set.

`VerifiedReceipt` describes the bytes checked during this call, including the
receipt SHA-256. It is a local result and cannot establish trusted signing time,
current authorization or historical revocation status. Keep the original receipt,
signing certificate and signed inputs. Use stable copies of files when verifying
and consuming them. Files can change after verification.

Invalid input and failed signatures raise `SignatureRefused`. Filesystem errors,
including existing output destinations, raise `StorageRefused`. Both derive
from `DeliveryRefused`. File publication uses the same no-replacement staging
as delivery. Failed checks never publish a receipt.

## Wire contract for other readers

- All JSON uses compact sorted ASCII keys, no extra whitespace or trailing newline,
  and decimal integer byte lengths. Digests are lowercase hexadecimal. The
  purpose matches `[a-z][a-z0-9.-]{0,63}` exactly.
- The signed message is the canonical JSON encoding of the claims object.
  Its fields are `kind` (content or manifest), `purpose`, `schema`
  (protocol-q/detached/v1), `sha512` of the exact content or manifest bytes,
  `signer_sha256` of the DER signing leaf, `size` in bytes, and `suite`.
  Use pure ML-DSA on these claims with the ASCII context
  `protocol-q/detached/v1/{kind}/{purpose}`. This is an application message
  containing a digest. Do not use HashML-DSA or an empty context.
- The detached object has exactly two fields, `claims` and `signature`. The
  latter is standard base64 with padding as needed. The reader reconstructs
  all claims from local policy and inputs and checks the exact wire encoding.
  The receipt limit is 8192 bytes.
- The manifest object has fields `artifacts` and `schema` (protocol-q/manifest/v1).
  Each artifact has `name`, `sha512` and `size`. Sort 1–128 entries by unique
  ASCII name matching `[a-z0-9][a-z0-9._-]{0,127}`. The manifest limit is 65536 bytes.

The [v1 content](../fixtures/detached/v1-content.json) and
[cnsa2 manifest](../fixtures/detached/cnsa2-manifest.json) vectors contain only
disposable public material. Decode payload_base64 and, where present, each value
of artifacts_base64. Use receipt_ascii as exact ASCII bytes. The vector file
digests are pinned in [the tests](../tests/test_signatures.py). Trusting a pin
packaged with an arbitrary incoming certificate would defeat the policy.

For applications that need signer rotation, revocation and evidence of prior
observation, see [signer history](signer-history.md).
