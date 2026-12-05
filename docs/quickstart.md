# Protocol-Q quickstart: five commands each, nothing else to install

Send one file to one person. Only they can open it, and they can check it came from you. Alice signs with ML-DSA-65, Bob's ML-KEM-768 key protects the file key, and AES-256-GCM catches any change to the bytes. Everything runs on your own machine. [Wire profile](https://github.com/AetherAi4/Protocol-Q/blob/main/PROFILE.md) · [Release files and checksums](https://github.com/AetherAi4/Protocol-Q/releases)

> **Preview.** `--backend native` needs nothing but this package. It is new and not yet qualified: it passes the differential tests against the OpenSSL reference, but the full cross-platform and Bouncy Castle matrix is still open. The default backend is still `openssl`, which needs a pinned OpenSSL 4.x (see [Using the OpenSSL backend](#using-the-openssl-backend)).

## Your first exchange

Alice is sending `report.txt` to Bob. Each of you runs five commands on your own computer, with Python 3.10 or newer.

**1. Install.** Make a virtual environment, step into it, and install. On Windows, the second line is `pq\Scripts\activate`. If your system calls Python `python3`, use that in the first line.

<!-- quickstart:both -->
```sh
python -m venv pq
. pq/bin/activate
python -m pip install "git+https://github.com/AetherAi4/Protocol-Q"
```

**2. Make your keys.** Use your own name. This writes two files and prints your fingerprint.

<!-- quickstart:alice -->
```sh
protocol-q keygen --backend native --name alice
```

<!-- quickstart:bob -->
```sh
protocol-q keygen --backend native --name bob
```

`alice.key` is your private key. It stays on your computer and nobody else should ever see it. `alice.pem` is safe to share.

**3. Swap `.pem` files, then read your fingerprints to each other.** Send your `.pem` any way you like, email is fine. Then read the fingerprint out loud on a call or in person, not in the same email. This is the step that proves the file really came from the other person, so don't skip it. If even one group of four characters is different, stop.

**4. Send and open.** Each command checks the other person's fingerprint before it does anything. Paste the fingerprint they read to you.

Alice seals the file for Bob and sends him `report.pq`:

<!-- quickstart:alice -->
```sh
protocol-q seal --backend native --to bob.pem --expect "<bob's fingerprint>" --key alice.key report.txt report.pq
```

Bob opens it:

<!-- quickstart:bob -->
```sh
protocol-q open --backend native --from alice.pem --expect "<alice's fingerprint>" --key bob.key report.pq report.txt
```

That's it. The first `--expect` also remembers the other person, so next time Alice can write `--to bob` and Bob can write `--from alice`.

## See a refusal

Change one byte of the envelope and try to open it again. Protocol-Q refuses, exits with code 2 and writes nothing.

```sh
python -c "b=bytearray(open('report.pq','rb').read()); b[-1]^=1; open('changed.pq','wb').write(b)"
protocol-q open --backend native --from alice --key bob.key changed.pq should-not-exist.txt
```

Opening to a file that already exists is refused too, so an old file is never overwritten.

## Good to know

- **Your private key is an unencrypted file.** Protocol-Q creates it readable by you alone (mode 0600, or an owner-only ACL on Windows), but keeping it safe, backed up and off shared drives is up to you. If you lose it, you can't open files sent to the old key.
- **Fingerprints are the whole trust model.** There is no certificate authority and no online lookup. People you've confirmed live in `~/.protocol-q/peers` (or `$PROTOCOL_Q_HOME/peers`). To see a fingerprint again, run `protocol-q fingerprint alice.pem`. To confirm someone without sending anything yet, run `protocol-q enroll bob.pem --expect "<bob's fingerprint>"`.
- **Fingerprints can also be read as words or scanned as a QR code.** `protocol-q fingerprint alice.pem --words` shows the same fingerprint as 25 words; the last one is a checksum, so one misheard word or two swapped words are refused rather than passed. `--qr` prints a QR code instead (install with `pip install "aether-protocol-q[qr]"` for that). `--expect` takes the hex, the words or the scanned QR text, and every form is checked against the full fingerprint. Which form is easier to read aloud hasn't been measured yet, so the steps above stay with hex.
- **Add `--profile v2` to both commands to seal the sender inside.** In the default layout the signature covers the encrypted envelope, so it shows who sealed it for you. With `--profile v2` on `seal` and `open`, both fingerprints are sealed inside the encryption and a re-signed envelope is refused.
- **Add `--suite cnsa2` to `keygen` and `seal` for the larger parameter sets** (ML-KEM-1024, ML-DSA-87). Both people need cnsa2 keys.
- **Already share a secret with the other person?** Add `--profile v2 --psk-file shared.key` to `seal` and `open`. The file is then also encrypted under that secret, so the recipient key alone does not open it. Details are in the README.
- **Limits.** The finished envelope must be 16 MiB or smaller. The output folder must support hard links.
- **Every command prints JSON** that names the backend it used.

## Using the OpenSSL backend

The OpenSSL backend is the qualified reference from RC4. Give it a trusted OpenSSL 4.0.4+ or 4.1.1+ executable and that file's SHA-256 with `--openssl PATH --sha256 DIGEST`, in place of `--backend native`. Keys and `.pem` files from either backend work with the other. The original explicit flags (`--sender-cert`, `--recipient-cert`, `--sender-sha256`, `--recipient-sha256`) still work.

## Checking the work

The source archive includes `PROFILE.md`, a frozen public vector and the Java peer used for the Bouncy Castle cross-check. [Preregistration and results for this backend](https://github.com/AetherAi4/Protocol-Q/blob/main/prereg/native.md)
