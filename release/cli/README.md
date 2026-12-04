# Protocol-Q

Send one file to one recipient. Alice signs the encrypted envelope with ML-DSA-65. Bob uses ML-KEM-768 to recover its content key and AES-256-GCM to authenticate and decrypt the file. This private release candidate is available for qualification and rights-holder review.

## Install the candidate

Use Python 3.10+ and the exact wheel or source archive from the handoff. Compare its SHA-256 with the independently obtained release receipt before installation. The following walkthrough uses PowerShell 7 on Windows. Each operator works in a separate, access-controlled, initially empty directory. Keep all private keys on their owner's machine. This CLI uses noninteractive file keys; use disposable identities for the walkthrough.

```powershell
py -3 -m venv venv
.\venv\Scripts\python -m pip install .\aether_protocol_q-0.1.0rc3-py3-none-any.whl
$q = (Resolve-Path .\venv\Scripts\protocol-q.exe).Path
# Alternative install input: aether_protocol_q-0.1.0rc3.tar.gz
```

Provision a trusted OpenSSL distribution and set `PROTOCOL_Q_OPENSSL` to the full executable path and `PROTOCOL_Q_OPENSSL_SHA256` to its approved digest. Set these from your provider distribution record. The CLI accepts OpenSSL 4.0.x from 4.0.4 and 4.1.x from 4.1.1. The reference Windows build used OpenSSL 4.1.1 from the conda-forge package `openssl-4.1.1-hcddeb53_0.conda`. Verify its CLI and accompanying DLLs against trusted distribution metadata before use. Both Alice and Bob run:

```powershell
$ssl = (Resolve-Path $env:PROTOCOL_Q_OPENSSL).Path
$pin = $env:PROTOCOL_Q_OPENSSL_SHA256
if ((Get-FileHash $ssl).Hash -ne $pin) { throw "Unexpected OpenSSL binary" }
$native = @('--openssl', $ssl, '--sha256', $pin.ToLowerInvariant())
```

## Exchange one file

**1. Bob generates his recipient key.** Send only `bob.pub.pem` to Alice using a binary-preserving transfer. Read its fingerprint to Alice over an independently authenticated channel.

```powershell
& $ssl genpkey -algorithm ML-KEM-768 -out bob.key
& $ssl pkey -in bob.key -pubout -out bob.pub.pem
(Get-FileHash bob.pub.pem).Hash
```

**2. Alice enrolls that public key and seals a file.** Check the received `bob.pub.pem` hash against Bob's independently supplied value. Stop on a mismatch. Create a short-lived sender identity and bind the verified Bob key into a recipient certificate.

```powershell
(Get-FileHash bob.pub.pem).Hash
Set-Content -Encoding ascii req.cnf @('[req]', 'distinguished_name=dn', '[dn]')
& $ssl genpkey -algorithm ML-DSA-65 -out alice.key
& $ssl req -new -x509 -config req.cnf -key alice.key -subj /CN=Alice -set_serial 1 -days 1 -out alice.pem
& $ssl x509 -new -force_pubkey bob.pub.pem -CA alice.pem -CAkey alice.key -set_serial 2 -subj /CN=Bob -days 1 -out bob.pem
Set-Content -Encoding ascii report.txt 'public training report'
& $ssl x509 -in alice.pem -outform DER -out alice.der
& $ssl x509 -in bob.pem -outform DER -out bob.der
$senderPin = (Get-FileHash alice.der).Hash
$recipientPin = (Get-FileHash bob.der).Hash
$peerPins = @('--sender-sha256', $senderPin, '--recipient-sha256', $recipientPin)
$senderPin
$recipientPin
& $q seal @native @peerPins --sender-cert alice.pem --recipient-cert bob.pem --key alice.key report.txt delivery.der
(Get-FileHash report.txt).Hash

```

Send `delivery.der`, `alice.pem` and `bob.pem` to Bob. Give Bob the report hash and the two certificate DER fingerprints over an independently authenticated channel. On Bob’s machine, set PROTOCOL_Q_SENDER_SHA256 and PROTOCOL_Q_RECIPIENT_SHA256 to those two authenticated values. Keep them separate from the envelope transfer. Keep `alice.key` on Alice's machine.

**3. Bob opens the file.** Check both certificate file hashes with Alice before opening. Compare the recovered file hash with Alice's report hash. Success returns JSON with the operation and destination.

```powershell
$peerPins = @('--sender-sha256', $env:PROTOCOL_Q_SENDER_SHA256, '--recipient-sha256', $env:PROTOCOL_Q_RECIPIENT_SHA256)
& $q open @native @peerPins --sender-cert alice.pem --recipient-cert bob.pem --key bob.key delivery.der recovered.txt
(Get-FileHash recovered.txt).Hash
```

**4. Observe a refusal.** Repeat the open using the same destination. It should exit 2 and preserve the existing file. For a damaged-envelope control, flip the last byte of a copy and choose a new destination. Check that the destination was never created.

```powershell
$bytes = [IO.File]::ReadAllBytes((Resolve-Path delivery.der))
$bytes[-1] = $bytes[-1] -bxor 1
[IO.File]::WriteAllBytes((Join-Path $PWD damaged.der), $bytes)
& $q open @native @peerPins --sender-cert alice.pem --recipient-cert bob.pem --key bob.key damaged.der denied.txt
Test-Path denied.txt
```

## Operating limits

The CLI checks the DER SHA-256 of both supplied certificates against the mandatory peer pins. The caller selects trusted peers and enforces their validity, rotation and revocation policy. This file tool does not perform online enrollment, chain validation or revocation lookup. Keep the OpenSSL executable, libraries, keys and certificate files under trusted local control. The 16 MiB limit applies to the final envelope including overhead. The destination filesystem must support hard links. Use a private plaintext directory. Recipients who lose their key need an authorized recovery copy to open old deliveries. Rotate and authenticate new peer keys for future sends. A recipient who already opened a file retains access to those plaintext bytes.

## Independent replay

The source archive includes `PROFILE.md`, a frozen public vector and `tests/CmsPeer.java`. The vector verifies offline without private keys. For two-way fixture qualification, compile the Java peer against Bouncy Castle JDK18on 1.87 (`bcprov`, `bcpkix`, `bcutil`). Run `python tests/qualify.py --help` for the two installed CLI paths, native provider pins, older-provider control and Java classpath. JAR digests are recorded in the qualification receipt. Java is needed only for the independent replay.
