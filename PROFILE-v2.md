# Protocol-Q v2 delivery profile

Candidate identifier: `protocol-q-v2`. Select `--profile v2` explicitly on the standalone CLI for both `seal` and `open`. A reader refuses any other profile and performs no fallback.

## CMS layers

The outer ContentInfo is DER CMS SignedData with one ML-DSA-65 signer. Its encapsulated content type is `id-ct-authEnvelopedData` (1.2.840.113549.1.9.16.1.23). Its attached eContent octets contain the DER **AuthEnvelopedData value** without a ContentInfo wrapper. Signed attributes bind the content type and digest. Verify the signature with the single independently pinned sender certificate. RC4 requires `id-data` and encapsulates the full nested ContentInfo.

AuthEnvelopedData has version 0, with one ML-KEM-768 KEMRecipientInfo, HKDF-SHA-256, a 32-byte KEK and AES-256 key wrap. The encrypted content uses `id-data` and AES-256-GCM with a fresh content key, 12-byte nonce and 16-byte tag. Resolve the recipient with the pinned certificate and decapsulate with its corresponding private key.

## Protected file frame

Offsets are zero-based. Fingerprints are SHA-256 of the complete DER X.509 leaf, encoded as raw digest bytes.

| Offset | Width in bytes | Required value |
| --- | --- | --- |
| 0 | 8 | Hex `50 51 46 49 4c 45 00 02` |
| 8 | 2 | Sender field tag and length, hex `01 20` |
| 10 | 32 | Sender signing certificate fingerprint |
| 42 | 2 | Recipient field tag and length, hex `02 20` |
| 44 | 32 | Recipient decapsulation certificate fingerprint |
| 76 | 4 | Unsigned big-endian file length |
| 80 | Declared length | Exact file bytes |

Only those two fields in that order are permitted. The frame ends at offset `80 + file length`. Refuse missing, duplicate, reordered, unknown or malformed fields, unknown magic/version, inconsistent lengths and trailing bytes. File bytes are opaque, including byte sequences that resemble fields. An empty file has declared length zero and a full authenticated frame.

The file limit is **16,769,024 bytes** (16 MiB minus 8 KiB), inclusive. The complete envelope limit is **16,777,216 bytes**, inclusive. These checks are independent. Seal checks both the file and resulting envelope. Open bounds the envelope read and checks the recovered frame and declared file length. Certificate inputs are single PEM leaves up to 65,536 bytes each. A CLI pin is exactly 64 hexadecimal characters, with either case accepted.

## Pre-shared key layer

Optional. When used, the frame magic is `PQFILE\0\x03` in place of `PQFILE\0\x02`, and the bytes after the 80-byte header are a layer in place of the bare file:

| Bytes | Contents |
| --- | --- |
| 32 | Salt, fresh for each envelope |
| 12 | AES-GCM nonce, fresh for each envelope |
| n + 16 | AES-256-GCM ciphertext of the file, then the tag |

The AES key is HKDF-SHA-256 over the pre-shared key with that salt and `info = "protocol-q pre-shared key layer v1" || 0x00 || sender fingerprint || recipient fingerprint`. The same `info` bytes are the GCM associated data. The pre-shared key is 32 to 1,024 bytes, used exactly as stored.

A reader given a key refuses a `\x02` frame. A reader given no key refuses a `\x03` frame. The magic is inside the AuthEnvelopedData, so the choice cannot be changed in transit. Readers from before this layer refuse `\x03` as a malformed frame. The largest file is 60 bytes smaller than without the layer.

This layer protects confidentiality only, and only as far as the pre-shared key stays secret. It is not part of CMS key derivation.

## Acceptance and claims

On seal, both supplied certificates must match the independently authenticated pins. The frame records both fingerprints. On open, validate both certificates against the expected pins, verify the signature, authenticate GCM, parse the whole frame, and compare each protected fingerprint to its corresponding pin. Publish only the file bytes after every check passes. Refusals publish zero new plaintext bytes and preserve a pre-existing destination. The CLI uses a hard link to publish a completed staging file without replacing a destination.

A successful open shows that the pinned sender signed an encrypted delivery that binds these file bytes to the pinned recipient certificate. Document authorship is a separate claim. The consuming application must verify any authorship evidence over the underlying document. Freshness, application audience and current release authority also require application-level evidence.

[RFC 5652](https://www.rfc-editor.org/rfc/rfc5652.html) · [RFC 5083](https://www.rfc-editor.org/rfc/rfc5083.html) · [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) · [RFC 9882](https://www.rfc-editor.org/rfc/rfc9882.html)
