# Aether.ProtocolQ for .NET 10

This preview seals and opens single-recipient Protocol-Q deliveries in process.
The library uses .NET cryptography and DER APIs. It has no Python subprocess or
third-party NuGet dependency. Python is the peer in the interoperability tests.

Use a .NET 10 runtime with ML-DSA, ML-KEM, AES-GCM and, for suite v1, SHAKE256.
This build opts into experimental key import and export APIs (SYSLIB5006 in
Cms.cs). The tested host is Linux x86-64 with system OpenSSL 3.5.10. Windows
and other hosts require separate qualification. No fallback provider is selected.

## Configure the peers

Supply an independently authenticated SHA-256 hex digest of each complete DER
leaf. Each file must hold one PEM certificate. Use the sender's signing leaf
and the recipient's encryption leaf. The two operations normally run on
different hosts, each with its own private key.

```csharp
using Aether.ProtocolQ;

var channel = new Channel(new Peer("sender-sign.pem", senderPin),
                          new Peer("receiver-encrypt.pem", recipientPin),
                          Layout.V2);

// Sender
byte[] wire = channel.SealBytes(payload, signingKeyPath, Suite.Cnsa2);

// Recipient
byte[] data = channel.OpenBytes(wire, decryptionKeyPath, minSuite: Suite.Cnsa2);
```

For files use `channel.SealFile(source, envelope, signingKeyPath)` and
`channel.OpenFile(envelope, output, decryptionKeyPath)`. Both return the
suite. Use a trusted destination directory with restrictive permissions and
a new output name. After all checks, a completed staging file is published
without replacement by hard link on Unix or a same-directory move on Windows.
Unix requires hard link support. On Windows restrict directory ACLs before use.
Staging cleanup is best effort if a filesystem operation fails.

- Choose Layout.V1 or Layout.V2 explicitly. Sealing defaults to Suite.V1.
  Opening has no minimum by default. Suite.Cnsa2 as a minimum rejects v1.
  The certificate pair selects the only acceptable algorithms and both CMS
  layers must agree. Only layout v2 protects both pins inside the encrypted frame.
- Supply a path to a single unencrypted PKCS#8 PEM key for the chosen role.
  This preview does not consume Python protected identity records. For v2 only,
  pass the same optional `psk: secretBytes` on both sides (32–1024 bytes).
  Missing, extra and wrong PSKs fail. Do not mutate input buffers during calls.
- Inputs and envelopes are bounded at 16 MiB. Layout v2 limits the file to
  16,769,024 bytes, reduced by 60 bytes with a PSK. Files are processed in
  memory. Managed buffers cannot guarantee secret erasure.
- Catch `DeliveryRefused` and use its `Reason` (Input, Storage or Provider).
  A signature or authentication failure emits no recovered bytes. Treat all
  refusals as failures. Do not retry with a weaker policy.

## Interoperability scope

This reader targets the Python native backend's emitted DER subset for v1 and
cnsa2. It requires issuer-and-serial identifiers, one signer and one recipient,
attached content, signed content type and digest, optional signed UTC time,
SHAKE256 with 64-byte output for v1 and SHA-512 for cnsa2. It refuses other
attributes, embedded certificates, UKM, alternate digest choices, slh192 and
other layouts. It does not cover every CMS encoding accepted by the Python
reader. Detached receipts and history remain separate Python APIs. Delivery
alone does not establish current authorization, authorship or freshness.

## Local package and tests

From the repository root with a .NET 10 SDK, build a local package with
`dotnet pack dotnet/Aether.ProtocolQ -c Release -o build/local-feed`.
Reference Aether.ProtocolQ version 0.2.0-preview.1 from that local feed.
No package publication is needed.

With the Python test dependencies installed, set `PROTOCOL_Q_DOTNET=1` and run
`python -m pytest -q -rs tests/test_dotnet.py`. The fixture copies the projects,
packs to a temporary feed, restores the console consumer by exact package
version with a fresh cache and compares its DLL with the package. The adapter
uses disposable test inputs only. Two extra cases require PROTOCOL_Q_OPENSSL
and PROTOCOL_Q_OPENSSL_SHA256 for the approved Python OpenSSL backend.
