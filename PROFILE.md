# Aether Protocol-Q delivery profile

Protocol-Q adopts the Protocol L post-quantum transport for a single-recipient, binary CMS delivery. It offers two named algorithm suites, `v1` and `cnsa2`. The sender chooses one with `--suite`. The receiver identifies it from the signed structure and refuses any envelope that mixes the two. `--min-suite` refuses anything weaker; the order is cnsa2 > v1. [Suite table and identifiers](protocol_q/provider.py) · [Refusal controls](tests/test_suites.py) The public test payload is the UTF-8 string `Protocol-Q public qualification fixture v1` followed by one LF. It contains no customer data.

## Suite v1 (default)

| Layer, outside to inside | Required for this profile |
| --- | --- |
| Transport authentication | DER CMS SignedData, attached binary content, one enrolled ML-DSA-65 signer. The fixture pins the sender certificate out of band. |
| Signed content | The exact DER ContentInfo containing AuthEnvelopedData. |
| Recipient | One KEMRecipientInfo for ML-KEM-768, HKDF-SHA-256, 32-byte wrapping key and AES-256 key wrap. |
| Content | AES-256-GCM with a fresh content key, a 12-byte nonce and a 16-byte authentication tag. Authenticate before releasing plaintext. |
| Application authorization | The product verifies the intended audience, plan, freshness, current trust and inner artifact signature before release. The synthetic message exercises transport only. |

An authorized endpoint selects this profile explicitly by policy. A receiver with unsupported algorithms holds the delivery. The comparison profiles serve as development controls. The fixture emits fresh randomized envelopes, so interoperability compares authenticated recovered content and the selected algorithms. A production sender must authenticate the recipient key at enrollment; a production receiver must authenticate the sender and current release authority. A public test certificate authorizes only its fixture.

The fixed vector consists of `fixtures/protocol-q-v1/envelope.der`, `sender.pem` and `manifest.json`. The manifest pins the wire digest, signed content digest and payload digest. The sender certificate verifies the public sample independently of a production CA. The generator discarded both private keys after checking recovery. Dynamic tests generate a new pair of fixture identities and exercise decryption and rejection cases.

## Suite cnsa2

This suite uses the CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87). Use of CNSA 2.0 in national security systems also depends on validated implementations and key custody. This tool makes no claim about either. [NSA CNSA 2.0 FAQ, U/OO/194427-22, PP-24-4014, Ver. 2.1, p. 3](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)

| Layer, outside to inside | Required for this suite |
| --- | --- |
| Transport authentication | DER CMS SignedData, attached binary content, one enrolled ML-DSA-87 signer. The signed-attribute digest is SHA-512 and nothing else. RFC 9882 also allows SHAKE256, OpenSSL's default for ML-DSA, but CNSA 2.0 lists only SHA-384 and SHA-512. [RFC 9882 §3.3](https://www.rfc-editor.org/rfc/rfc9882.html#section-3.3) |
| Signed content | The exact DER ContentInfo containing AuthEnvelopedData. |
| Recipient | One KEMRecipientInfo for ML-KEM-1024, HKDF-SHA-384, 32-byte wrapping key and AES-256 key wrap. RFC 9936 requires peers to support HKDF-SHA-256 and permits others. A peer that implements only the required set cannot open cnsa2. [RFC 9936 §2.1](https://www.rfc-editor.org/rfc/rfc9936.html#section-2.1) |
| Content | AES-256-GCM with a fresh content key, a 12-byte nonce and a 16-byte authentication tag. Authenticate before releasing plaintext. |
| Application authorization | As for v1. |

Seal refuses a recipient certificate, sender certificate or sender key whose type does not match the chosen suite. The refusal names both types. [Key-type refusals](tests/test_suites.py)

The cnsa2 vector is `fixtures/protocol-q-cnsa2-v1/`, generated the same way as v1 by [tools/generate_fixture.py](tools/generate_fixture.py). Its 6,780-byte envelope holds a 4,627-byte ML-DSA-87 signature, a 1,568-byte ML-KEM-1024 ciphertext, the 43-byte payload and the same 542 bytes of other material as v1. At 1 MiB the suite added 6,752 bytes, against 4,954 for v1. These figures come from a development OpenSSL 4.0.4 build. They become release evidence after the qualified-host rerun. [Fixture manifest](fixtures/protocol-q-cnsa2-v1/manifest.json) · [Provisional wire cost](evidence/wire-cost-cnsa2.provisional.json) · [FIPS 203, Table 3](https://doi.org/10.6028/NIST.FIPS.203) · [FIPS 204, Table 2](https://doi.org/10.6028/NIST.FIPS.204)

## Suite slh192

This suite pairs the v1 recipient half with a stateless hash-based signature. The signature's security rests on SHA-2 and not on a lattice problem. Confidentiality is unchanged from v1 and still depends on ML-KEM-768. SLH-DSA is not in the CNSA 2.0 list. [RFC 9814](https://www.rfc-editor.org/rfc/rfc9814.html) · [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)

| Layer, outside to inside | Required for this suite |
| --- | --- |
| Transport authentication | DER CMS SignedData, attached binary content, one enrolled SLH-DSA-SHA2-192s signer (`2.16.840.1.101.3.4.3.22`), no algorithm parameters. The signed-attribute digest is SHA-512 and nothing else. |
| Signed content, recipient, content | As for v1: ML-KEM-768, HKDF-SHA-256, AES-256 key wrap, AES-256-GCM. |

v1 and slh192 share a recipient key type, so the signature algorithm names the suite and the recipient half is checked against it. An identity is the SLH-DSA signing certificate followed by an ML-KEM-768 certificate it issued. Both certificate signatures are checked in the approved OpenSSL, because the Python library has no SLH-DSA.

Measured on Linux with OpenSSL 4.1.1, a 1,024-byte file in the v2 layout gives an 18,897-byte envelope and takes about 0.6 s to seal. Only the OpenSSL engine runs this suite. No independent implementation has opened one of its envelopes. [Tests](tests/test_slh192_psk.py) · [Measured cost](evidence/slh192-psk-cost.linux-openssl-4.1.1.json)

## Verify the public vector

Use an OpenSSL build that supports ML-DSA-65 in CMS. For the cnsa2 vector, substitute `fixtures/protocol-q-cnsa2-v1` and use a build that supports ML-DSA-87. From the directory containing this profile, run the following in a new working copy of the four-file kit. OpenSSL 4.1.1 was used for qualification.

```sh
openssl dgst -sha256 fixtures/protocol-q-v1/envelope.der
openssl cms -verify -binary -inform DER -nointern -noverify -certfile fixtures/protocol-q-v1/sender.pem -in fixtures/protocol-q-v1/envelope.der -out inner.der
openssl dgst -sha256 inner.der
```

Compare the first digest with `signed_sha256` in the manifest. After successful signature verification, compare the second with `encrypted_sha256`. The file `inner.der` is still encrypted. Here `-nointern` selects the supplied fixture signer and `-noverify` skips certificate-chain validation for this pinned test certificate. Live deployments establish peer trust separately. The manifest also records the known public payload digest. Opening a freshly generated envelope requires the corresponding recipient private key.

The released profile and vector are available under [Apache-2.0 in the CLI release tag](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/LICENSE).

[ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) · [CMS ML-KEM](https://www.rfc-editor.org/rfc/rfc9936.html) · [CMS ML-DSA](https://www.rfc-editor.org/rfc/rfc9882.html)
