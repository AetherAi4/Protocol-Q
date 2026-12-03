# Aether Protocol-Q delivery profile

Protocol-Q v1 adopts the Protocol L post-quantum transport suite for a single-recipient, binary CMS delivery. The public test payload is the UTF-8 string `Protocol-Q public qualification fixture v1` followed by one LF. It contains no customer data.

| Layer, outside to inside | Required for this profile |
| --- | --- |
| Transport authentication | DER CMS SignedData, attached binary content, one enrolled ML-DSA-65 signer. The fixture pins the sender certificate out of band. |
| Signed content | The exact DER ContentInfo containing AuthEnvelopedData. |
| Recipient | One KEMRecipientInfo for ML-KEM-768, HKDF-SHA-256, 32-byte wrapping key and AES-256 key wrap. |
| Content | AES-256-GCM with a fresh content key and fresh nonce. Authenticate before releasing plaintext. |
| Application authorization | The product verifies the intended audience, plan, freshness, current trust and inner artifact signature before release. The synthetic message exercises transport only. |

An authorized endpoint selects this profile explicitly by policy. A receiver with unsupported algorithms holds the delivery. The comparison profiles serve as development controls. The fixture emits fresh randomized envelopes, so interoperability compares authenticated recovered content and the selected algorithms. A production sender must authenticate the recipient key at enrollment; a production receiver must authenticate the sender and current release authority. A public test certificate authorizes only its fixture.

The fixed vector consists of `fixtures/protocol-q-v1/envelope.der`, `sender.pem` and `manifest.json`. The manifest pins the wire digest, signed content digest and payload digest. The sender certificate verifies the public sample independently of a production CA. The generator discarded both private keys after checking recovery. Dynamic tests generate a new pair of fixture identities and exercise decryption and rejection cases.

Proposed publication under Apache-2.0 for this profile and the named public fixture files is pending rights-holder approval.

[ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) · [CMS ML-KEM](https://www.rfc-editor.org/rfc/rfc9936.html) · [CMS ML-DSA](https://www.rfc-editor.org/rfc/rfc9882.html)
