# Historical four-file profile review

The installable Apache-2.0 CLI is distributed from the [public release](https://github.com/AetherAi4/Protocol-Q/releases/tag/v0.1.0rc4) with [its own source inventory](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/RIGHTS.md). The procedure below records the earlier, narrower owner-review candidate.

The proposed distribution consists of the following four files. The source repository is private.

| File | Review purpose |
| --- | --- |
| `PROFILE.md` | Aether's single-recipient CMS profile and offline verification instructions |
| `fixtures/protocol-q-v1/envelope.der` | Generated CMS envelope over the published synthetic payload |
| `fixtures/protocol-q-v1/sender.pem` | Public certificate for the fixture signer |
| `fixtures/protocol-q-v1/manifest.json` | SHA-256 digests identifying the envelope, signed inner content and known plaintext |

## Build an owner-review candidate

Run `python tools/export_profile.py <commit> <new-output.zip>` inside this checkout. The command reads the four committed blobs and emits a deterministic ZIP and a JSON receipt on standard output. The receipt records the resolved source revision, archive digest, and each member digest. Keep that receipt with the private release record. Extract the ZIP into a clean directory and run the two digest checks and signature verification in the profile. A second build from the same revision should produce byte-identical output.

## License and publication decision

The proposal is Apache-2.0 for the profile and public vector. The owner should confirm redistribution rights for the Protocol L-derived profile and generated assets and approve the license for this exact content. The review ZIP carries the proposal. After approval, add the approved license text, update the pending-license paragraph, rebuild, and review the final distribution digest. Use a clean public release destination containing only the approved distribution and its license. [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)

The private Git history, runtime, third-party libraries, provider executables, research tools, test keys and product receipts are outside this distribution. Client enrollment and the Ship canary are independent product qualification decisions.
