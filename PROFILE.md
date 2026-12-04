# Aether Protocol-Q delivery profile

Protocol-Q v1 adopts the Protocol L post-quantum transport suite for a single-recipient, binary CMS delivery. The public test payload is the UTF-8 string `Protocol-Q public qualification fixture v1` followed by one LF. It contains no customer data.

| Layer, outside to inside | Required for this profile |
| --- | --- |
| Transport authentication | DER CMS SignedData, attached binary content, one enrolled ML-DSA-65 signer. The fixture pins the sender certificate out of band. |
| Signed content | The exact DER ContentInfo containing AuthEnvelopedData. |
| Recipient | One KEMRecipientInfo for ML-KEM-768, HKDF-SHA-256, 32-byte wrapping key and AES-256 key wrap. |
| Content | AES-256-GCM with a fresh content key, a 12-byte nonce and a 16-byte authentication tag. Authenticate before releasing plaintext. |
| Application authorization | The product verifies the intended audience, plan, freshness, current trust and inner artifact signature before release. The synthetic message exercises transport only. |

An authorized endpoint selects this profile explicitly by policy. A receiver with unsupported algorithms holds the delivery. The comparison profiles serve as development controls. The fixture emits fresh randomized envelopes, so interoperability compares authenticated recovered content and the selected algorithms. A production sender must authenticate the recipient key at enrollment; a production receiver must authenticate the sender and current release authority. A public test certificate authorizes only its fixture.

The fixed vector consists of `fixtures/protocol-q-v1/envelope.der`, `sender.pem` and `manifest.json`. The manifest pins the wire digest, signed content digest and payload digest. The sender certificate verifies the public sample independently of a production CA. The generator discarded both private keys after checking recovery. Dynamic tests generate a new pair of fixture identities and exercise decryption and rejection cases.

## Verify the public vector

Use an OpenSSL build that supports ML-DSA-65 in CMS. From the directory containing this profile, run the following in a new working copy of the four-file kit. OpenSSL 4.1.1 was used for qualification.

```sh
openssl dgst -sha256 fixtures/protocol-q-v1/envelope.der
openssl cms -verify -binary -inform DER -nointern -noverify -certfile fixtures/protocol-q-v1/sender.pem -in fixtures/protocol-q-v1/envelope.der -out inner.der
openssl dgst -sha256 inner.der
```

Compare the first digest with `signed_sha256` in the manifest. After successful signature verification, compare the second with `encrypted_sha256`. The file `inner.der` is still encrypted. Here `-nointern` selects the supplied fixture signer and `-noverify` skips certificate-chain validation for this pinned test certificate. Live deployments establish peer trust separately. The manifest also records the known public payload digest. Opening a freshly generated envelope requires the corresponding recipient private key.

The released profile and vector are available under [Apache-2.0 in the CLI release tag](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/LICENSE).

[ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) Â· [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) Â· [CMS ML-KEM](https://www.rfc-editor.org/rfc/rfc9936.html) Â· [CMS ML-DSA](https://www.rfc-editor.org/rfc/rfc9882.html)
