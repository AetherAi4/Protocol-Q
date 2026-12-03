# Protocol-Q

**Aether post-quantum cryptography for package delivery.** Protocol-Q carries the Protocol L delivery profile into a standalone repository. ML-KEM-768 establishes a shared secret for one recipient. HKDF-SHA-256 derives the wrapping key, AES-256 key wrap protects the content key, and AES-256-GCM protects the payload. The sender signs the encrypted CMS envelope with ML-DSA-65. The receiver verifies it against a separately pinned sender certificate before opening the package.

The intended consumers are Predator and Atlas. The CLI seals and opens files with operator-supplied keys and separately runs a native CMS qualification harness with ephemeral fixture identities. Production enrollment, audience and plan binding, revocation, independent CMS interoperability and installed Predator/Atlas admission still require qualification. An Atlas package keeps its own inner release signature. An unavailable provider holds the delivery. Classical comparison profiles are opt-in. [Wire profile](PROFILE.md) · [Native comparison results](evidence/windows-native.json)

## Seal and open a file

Install with `python -m pip install .`. Provision a single trusted ML-DSA-65 sender certificate, an ML-KEM-768 recipient certificate and the corresponding private key on each owning endpoint. Select these certificates from an authenticated enrollment. Supply the approved OpenSSL binary and its SHA-256 on both ends.

~~~sh
protocol-q seal --openssl /path/to/openssl --sha256 APPROVED_DIGEST --sender-cert sender.pem --recipient-cert recipient.pem --key sender.key package.atlas delivery.der
protocol-q open --openssl /path/to/openssl --sha256 APPROVED_DIGEST --sender-cert sender.pem --recipient-cert recipient.pem --key recipient.key delivery.der recovered.atlas
~~~

The reader accepts a single-signer, single-recipient envelope. It verifies the pinned sender, checks the DER algorithms and GCM parameters, and authenticates the ciphertext before creating an output file. Existing output paths refuse replacement. Input and envelope size are bounded at 16 MiB; the output directory must support hard links. Protect the decrypted output directory with the recipient's access policy. The caller supplies current authorization and verifies the inner artifact before releasing it.

## Run the PQC fixture

Install Python 3.10+ and a trusted OpenSSL 4.0.x (4.0.4+) or 4.1.x (4.1.1+) installation with the required algorithms. Check vendor patch guidance for the specific build. Provision the executable, its shared libraries and provider modules from approved build provenance. The supplied SHA-256 covers the executable only.

~~~sh
python -m pip install ".[test]"
protocol-q compare --openssl /absolute/path/to/openssl --sha256 APPROVED_EXECUTABLE_SHA256
protocol-q compare --openssl /absolute/path/to/openssl --sha256 APPROVED_EXECUTABLE_SHA256 --baselines --repeats 5
~~~

The runner generates test-only identities in a temporary directory and measures a fixed 43-byte public message. The recipient uses its private key to decapsulate the shared secret. The sender signature and GCM tag are independently checked. For each profile the harness verifies exact recovery, distinct fresh encryptions, changed sender signature, wrong trusted signer, a validly re-signed damaged GCM tag and a wrong recipient key. It observes DER sizes and median elapsed time over encrypt, sign, verify and decrypt, including four CLI process starts and excluding identity generation. Wall time and tamper rejection measure implementation behavior. Neither estimates the cost of cryptanalysis.

| Profile | Recipient and sender | Interpretation |
| --- | --- | --- |
| Protocol-Q (default) | ML-KEM-768 and ML-DSA-65 | Both parameter sets target NIST security category 3 under their specified assumptions. |
| RSA-3072 comparison | RSA-OAEP-SHA256 and RSA-PSS-SHA256 | Classical public-key comparison. |
| P-256 comparison | Ephemeral-static ECDH with SHA-256 KDF and ECDSA-SHA256 | Classical elliptic-curve comparison. |

All three use AES-256-GCM. The classical public-key operations have a different quantum threat model. NIST categories describe primitive targets; trust configuration and the full implementation also determine delivery security. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [ML-KEM in CMS](https://www.rfc-editor.org/rfc/rfc9936.html) · [ML-DSA in CMS](https://www.rfc-editor.org/rfc/rfc9882.html)

## Run the security comparisons as tests

Set `PROTOCOL_Q_OPENSSL` to the trusted absolute binary path and `PROTOCOL_Q_OPENSSL_SHA256` to its approved executable digest, then run `python -m pytest -q`. Supplying an incorrect digest fails before invocation. Without a configured provider the native tests are explicitly skipped. Use the optional IBM dependencies to exercise the IBM tests. The comparison JSON includes provider identity, payload digest and observed results.

## Optional Nano and IBM integration

~~~sh
python -m pip install ".[ibm,test]"
protocol-q ibm-probe
protocol-q ibm-probe --live-backend ENROLLED_BACKEND_NAME
~~~

The default runs a public one-qubit circuit via Qiskit Runtime SamplerV2 on local FakeFez. The live option uses a preconfigured IBM account to read the named device target and compile the circuit. Nano's target fingerprint and per-instruction validation bind the result to the actual target. This path submits no hardware jobs. Quantum measurements are independent of cryptographic key generation. OpenSSL supplies the cryptographic randomness for all delivery fixtures.

## Source and release scope

The delivery profile is based on the Aether Atlas Protocol L synthetic rehearsal. The classical decision-signing service, trade data, credentials and histories from the private repositories are outside this checkout. Nano's target inspection and canonical encoding come from the MIT-licensed Nano repository at `a1884e4fbbcb5bf6f4345e5856d0ce1348d8764d`; their original notice accompanies the code. [Nano compilation source](https://github.com/AetherAi4/Nano/blob/a1884e4fbbcb5bf6f4345e5856d0ce1348d8764d/nano_qsearch/compile.py) · [Nano license](LICENSES/Nano-MIT.txt)

Private review candidate. Apache-2.0 is proposed for the delivery profile and original public fixtures, pending owner approval. Review the distribution manifest, dependency notices and rights for any additional harness code before public release.
