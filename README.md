# Protocol-Q — post-quantum file encryption

**Send a signed, encrypted file to one recipient.** Protocol-Q is a local Python CLI that uses OpenSSL to encrypt for the recipient with ML-KEM-768 and sign the envelope with ML-DSA-65. The recipient checks both certificate fingerprints and authenticates the file before writing plaintext.

Windows and Ubuntu exchanged files in both directions on one workstation. An independent CMS implementation, Bouncy Castle, opened files produced by Protocol-Q, and Protocol-Q opened files produced by Bouncy Castle. [Test receipts](evidence/rc4-platforms.json)

## Try the CLI

In an activated Python 3.10+ virtual environment, install the Apache-2.0 RC4 preview directly from GitHub. The URL pins the published wheel’s SHA-256.

```sh
python -m pip install "https://github.com/AetherAi4/Protocol-Q/releases/download/v0.1.0rc4/aether_protocol_q-0.1.0rc4-py3-none-any.whl#sha256=8745df19d29459ab880a874a8c857d2dd8eada5cbe34331f91b0589b5eef0082"
protocol-q --help
```

The help lists `seal` and `open`. To exchange your first file, follow the quickstart to select a qualified OpenSSL build and authenticate the peer fingerprints. [Two-person Windows quickstart](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/README.md) · [Release files and checksums](https://github.com/AetherAi4/Protocol-Q/releases/tag/v0.1.0rc4)

## What travels with a package

```text
CMS SignedData                         ML-DSA-65 sender signature
└── CMS AuthEnvelopedData
    ├── Recipient information          ML-KEM-768 → HKDF-SHA-256 → AES-256 key wrap
    └── Encrypted package + tag        AES-256-GCM
```

The sender needs an authenticated recipient public key. The recipient needs a trusted sender certificate and its own decapsulation key. The reader checks the exact sender pin and allowed suite, verifies the signature, then authenticates the ciphertext before creating the output file. A successful transport open returns package bytes. The consuming application still checks the audience, current authorization, approved plan and inner release signature. [Wire profile](PROFILE.md) · [CMS ML-KEM](https://www.rfc-editor.org/rfc/rfc9936.html) · [CMS ML-DSA](https://www.rfc-editor.org/rfc/rfc9882.html)

The complete envelope must fit within 16 MiB. Choose a new output filename on a filesystem that supports hard links. The quickstart includes a one-byte tampering test and its expected refusal.

## Tested platforms

The RC4 wheel and source distribution passed on Windows x64 and an offline Ubuntu 24.04.5 x86-64 guest with OpenSSL 4.1.1. On Ubuntu, each install pairing exchanged files with Bouncy Castle 1.87 in both directions and passed all 11 refusal controls. A separate Windows-to-Ubuntu and Ubuntu-to-Windows exchange recovered both binary files exactly. Each endpoint generated and retained its own private keys. Both operating systems ran on one physical workstation. [Platform receipt](evidence/rc4-platforms.json) · [Original Windows receipt](https://github.com/AetherAi4/Protocol-Q/releases/download/v0.1.0rc4/qualification.json)

Native macOS and an independent two-person exchange on separate machines remain open. The release handoff includes the download hashes, source comparison, and public install receipt. [Release handoff](RELEASE.md) · [Replay RC4 on another host](release/replay-rc4.md)

## Security and wire cost

**Why choose this profile?** For a package that must stay confidential for years, both the recipient key exchange and the sender signature matter. ML-KEM-768 and ML-DSA-65 target NIST post-quantum security category 3. RSA-3072 and P-256 carry roughly 128 bits of estimated classical strength and are vulnerable to a sufficiently capable quantum computer. All three fixtures encrypt the file bytes with AES-256-GCM. NIST assigns the category to the public-key primitives. The full delivery also depends on enrollment, implementation and key custody. [NIST transition guidance, Tables 2–5](https://doi.org/10.6028/NIST.IR.8547) · [NIST key-management guidance, Table 2](https://doi.org/10.6028/NIST.SP.800-57pt1r5)

**What does that choice cost on the wire?** The table shows signed envelope bytes from one Windows OpenSSL 4.1.1 run. Each cell represents the final envelope of two successful fresh round trips on the same public input. Sender certificates were provisioned separately. ECDSA signature encoding can change a P-256 total slightly between runs. [Measured results](evidence/wire-cost.json) · [Reproduce the measurements](tests/test_wire_cost.py)

| Public payload | Protocol-Q | RSA-3072 / PSS | P-256 ECDH / ECDSA |
| --- | ---: | ---: | ---: |
| 43 B | 4,982 B | 1,329 B | 661 B |
| 4 KiB | 9,039 B | 5,386 B | 4,718 B |
| 1 MiB | 1,053,530 B | 1,049,877 B | 1,049,208 B |

The frozen 4,982-byte envelope contains a **3,309-byte ML-DSA signature**, a **1,088-byte ML-KEM ciphertext**, 43 bytes of encrypted payload and 542 bytes for everything else, including the wrapped key, nonce, GCM tag, signer and recipient identifiers, and DER framing. That explains why the difference is conspicuous on a short message. At 1 MiB, Protocol-Q added **4,954 bytes (0.472% of payload)** in this run. [Public vector](fixtures/protocol-q-v1/manifest.json) · [FIPS 203, Table 3](https://doi.org/10.6028/NIST.FIPS.203) · [FIPS 204, Table 2](https://doi.org/10.6028/NIST.FIPS.204)

Every profile recovered identical bytes and rejected a changed signature, an untrusted signer, a wrong recipient key and a re-signed damaged GCM tag at every measured size. Re-signing the damaged ciphertext makes the last check reach AEAD verification. The separate five-round timing receipt includes four CLI process starts per round and excludes key generation. Timing and rejection counts establish local behavior; estimating cryptanalytic work requires a threat model. [Native comparison receipt](evidence/windows-native.json)

## Reproduce the evidence

**Installed confidential delivery.** The qualified entry points are `atlas-delivery deliver/receive` and `predator ship deliver/receive`. They accept a signed verification manifest, a separately supplied target ZIP and host-owned peer and release policies. Four operations agreed on one approved release result. A separate exchange encrypted and recovered the generated ZIP bytes in both directions. A client canary requires fresh evidence from the enrolled recipient. Inner Atlas signing still uses Ed25519. [Two-way replay guide](tests/interop/README.md) · [Build pins and tests](evidence/product-builds.json) · [Atlas integration](https://github.com/AetherAi4/AETHER-ATLAS/pull/208) · [Predator integration](https://github.com/AetherAi4/AETHER-PREDATOR-M/pull/547)

```sh
python -m pip install ".[test]"
protocol-q compare --openssl /absolute/path/to/openssl --sha256 APPROVED_DIGEST
protocol-q compare --openssl /absolute/path/to/openssl --sha256 APPROVED_DIGEST --baselines --repeats 5
```

For pytest, set `PROTOCOL_Q_OPENSSL` to the trusted absolute executable path and `PROTOCOL_Q_OPENSSL_SHA256` to its approved digest. Run `python -m pytest -q`. Run `python -m pytest -q -s tests/test_wire_cost.py` to see each profile's measurements at each payload size. Without a configured provider, pytest marks native cases skipped. Classical suites are available only in the comparison harness.

The pinned native provider opened the public RFC 9936 Appendix C reference and rejected its modified tag. A separate installed CLI round trip recovered the target-profile payload. The published reference uses ML-KEM-512. Protocol-Q's own fixtures use ML-KEM-768. [Reference receipt](evidence/native-reference.json) · [RFC 9936 Appendix C](https://www.rfc-editor.org/rfc/rfc9936.html#appendix-C)

## Optional IBM target probe

```sh
python -m pip install ".[ibm,test]"
protocol-q ibm-probe
protocol-q ibm-probe --live-backend ENROLLED_BACKEND_NAME
```

The default samples a public one-qubit circuit through Qiskit Runtime SamplerV2 on local FakeFez. With a configured account, the live option reads the named target and compiles the circuit. Nano's target fingerprint and instruction validation bind the result to the target inspected. The live path is compile-only. OpenSSL supplies the cryptographic randomness used for delivery.

## Source and release scope

The profile descends from the Atlas Protocol L rehearsal. Nano's target inspection and canonical encoding come from MIT-licensed Nano at `a1884e4fbbcb5bf6f4345e5856d0ce1348d8764d`. [Nano compilation source](https://github.com/AetherAi4/Nano/blob/a1884e4fbbcb5bf6f4345e5856d0ce1348d8764d/nano_qsearch/compile.py) · [Nano notice](LICENSES/Nano-MIT.txt)

The Apache-2.0 distribution covers the files in the CLI release tag, including the Protocol L-derived runtime and generated public vector. This development branch also houses separate Aether integrations and research tooling. [Distribution inventory and notices](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/RIGHTS.md) · [License](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/LICENSE)
