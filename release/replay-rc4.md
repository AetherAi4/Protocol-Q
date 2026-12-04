# Replay Protocol-Q RC4 on another host

This procedure checks the public wheel and source distribution with an independently implemented CMS peer. It exercises the installed CLI in both sender and recipient roles. Use disposable fixture identities. Java is a test dependency. Everyday file delivery uses Python and the approved OpenSSL distribution.

## Prepare the host

Use Python 3.12+ with `venv` and pip, a JDK with `java` and `javac` on PATH, and a filesystem supporting hard links. The replay downloads Python packages from PyPI and three digest-pinned Bouncy Castle 1.87 JARs from Maven Central. These requirements apply to this replay tool.

Supply a trusted OpenSSL build in the qualified version range and a separate older OpenSSL for the refusal control. The recorded Ubuntu run used OpenSSL 4.1.1 and Ubuntu's OpenSSL 3.0.13. Authenticate the executable and accompanying libraries against your provider's distribution record. For the Linux x86-64 reference, the conda-forge package was `openssl-4.1.1-h781a0a9_0.conda`, SHA-256 `69445c8638b4934e4ab014d50883c048e941356d096fb1ef33f5e5d7adde5cda`. [Provider release metadata](https://api.anaconda.org/release/conda-forge/openssl/4.1.1)

Set `PROTOCOL_Q_OPENSSL` and `OLDER_OPENSSL` to the absolute executable paths. Set `PROTOCOL_Q_OPENSSL_SHA256` and `OLDER_SHA256` to the approved binary digests for your platform. Export all four variables in your shell.

## Run on a fresh Unix host

Run this block from the repository revision containing this guide. Use a fresh downloads directory and receipt filename. The checksums below identify the exact RC4 artifacts.

```sh
set -eu
: "${PROTOCOL_Q_OPENSSL:?}" "${PROTOCOL_Q_OPENSSL_SHA256:?}" "${OLDER_OPENSSL:?}" "${OLDER_SHA256:?}"
mkdir rc4-downloads
base=https://github.com/AetherAi4/Protocol-Q/releases/download/v0.1.0rc4
for file in aether_protocol_q-0.1.0rc4-py3-none-any.whl aether_protocol_q-0.1.0rc4.tar.gz; do
  curl --fail --location --silent --show-error "$base/$file" -o "rc4-downloads/$file"
done
python3 tools/replay_cli_release.py --downloads rc4-downloads \
  --wheel-sha256 8745df19d29459ab880a874a8c857d2dd8eada5cbe34331f91b0589b5eef0082 \
  --sdist-sha256 8ce718ed2201a510bd8f433349307f19f33aacb5126d076177f90cb49efb8c79 \
  --older-openssl "$OLDER_OPENSSL" --older-sha256 "$OLDER_SHA256" \
  --output rc4-host-receipt.json
```

Expect two rows, one per direction between separately installed distributions. In each row the source and both Java exchange digests should match, `cli_to_cli_exact` should be true and all eleven refusal controls should report exit 2 with no new output. The harness also checks that a pre-existing destination keeps its contents. Fresh keys and encryption randomness produce different envelope hashes on each run.

## Independent operator handoff

An independent operator can return the generated receipt, OS and architecture, provider distribution identifier and any setup step that required help. For a user trial, have two people follow the [two-person quickstart](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/README.md) on separate machines. Authenticate the enrollment and certificate fingerprints over an independently trusted channel. Return the SHA-256 of the synthetic file before and after delivery, the damaged-envelope exit status, whether a denied output appeared and whether an existing destination survived a retry. Keep private keys, private payloads and identifying machine details on the endpoints.
