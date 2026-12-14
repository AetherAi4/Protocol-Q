# Pinned Python delivery

A channel represents one direction. Supply one signing certificate for the sender and one
encryption certificate for the recipient, each in its own PEM file. Confirm the SHA-256
of each leaf's DER independently. The identity bundle fingerprint covers the signing
certificate only. Do not substitute it for the encryption pin.

```python
from pathlib import Path
from protocol_q.sdk import Channel, Peer

channel = Channel(Peer(Path("alice-sign.pem"), alice_sign_pin),
                  Peer(Path("bob-encrypt.pem"), bob_encrypt_pin), "v2")
wire = channel.seal_bytes(backend, b"example", Path("alice-sign.key"))
payload = channel.open_bytes(backend, wire, Path("bob-decrypt.key"), min_suite="v1")
```

Pass a configured Provider or backend and one operation-specific key path.
The native backend also accepts [Windows DPAPI](windows-custody.md), [PKCS#11](token-custody.md) and
[password-protected](password-keys.md) identity references for either role. Both file and byte methods accept a protected PSK reference for v2. The byte
methods take immutable bytes and return bytes. They keep payloads in memory, snapshot
public certificates in a temporary directory and resolve the supplied key source. The file methods
`seal_file(backend, source, output, signing_key)` and
`open_file(backend, source, output, decryption_key)` take Path arguments and return
the suite name. Use a fresh output path. Existing files are never replaced.

Select layout v1 or v2 explicitly. Sealing defaults to suite v1. Opening has no minimum
unless you set min_suite. Both methods accept optional psk bytes (32–1024 bytes, v2 only).
The existing profile limits and v2 frame checks apply. Only v2 binds both pins inside
the encrypted frame.

Catch DeliveryRefused for all SDK refusals. InputRefused covers pins, malformed data,
profile checks and native authentication failures. StorageRefused covers I/O failures.
ProviderRefused covers provider process errors including OpenSSL verification failures.
Avoid exposing chained diagnostic exceptions to untrusted callers.

## Detached verification

See [detached signatures and manifest receipts](detached-signatures.md) for
signing content independently of delivery and verifying named artifact sets.

For a .NET consumer, see the [NuGet build and Python interoperability scope](../dotnet/README.md).

For an optional local second factor around a trusted SDK operation, see
[replay-safe operator authentication](operator-auth.md).
