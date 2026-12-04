# Protocol-Q CLI release handoff

AetherAi4 distributes the standalone CLI as a GitHub prerelease. The RC4 tag points to source commit `2279bb821f90bf6f1be2b934b71446f20eace61c`. Its 17-file tree defines the Apache-2.0 distribution, including the Protocol L-derived runtime and the generated public fixture. [Download RC4](https://github.com/AetherAi4/Protocol-Q/releases/tag/v0.1.0rc4) · [Approved inventory](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/RIGHTS.md)

RC4 verifies the pinned signer’s signature over the encrypted envelope. Workflows that need evidence of document authorship should separately verify a signature over the document bytes against the expected author’s key.

## Install and verify

Download the wheel or source distribution and compare its SHA-256 before installation. Use Python 3.10+ and a trusted OpenSSL build in the qualified range. The quickstart covers provider verification, peer enrollment, sending and receiving a file, and checking refusal on tampering. [Two-person quickstart](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/README.md)

| RC4 asset | SHA-256 |
| --- | --- |
| `aether_protocol_q-0.1.0rc4-py3-none-any.whl` | `8745df19d29459ab880a874a8c857d2dd8eada5cbe34331f91b0589b5eef0082` |
| `aether_protocol_q-0.1.0rc4.tar.gz` | `8ce718ed2201a510bd8f433349307f19f33aacb5126d076177f90cb49efb8c79` |

## Reproduce the source inventory

From this development checkout, fetch the RC4 tag and use two new destination names. The exporter reads the standalone source commit pinned in `release/cli/SOURCE_COMMIT` and prints the revision it exported. A clean diff confirms that all 17 filenames and their contents match the published source. For the opt-in v2 candidate, use the [v2 replay instructions](release/replay-v2.md).

```sh
git fetch origin tag v0.1.0rc4
python tools/export_cli.py HEAD rc4-staged
git archive --format=tar --prefix=rc4-tagged/ --output=rc4-tagged.tar v0.1.0rc4
tar -xf rc4-tagged.tar
git diff --no-index --exit-code -- rc4-tagged rc4-staged
```

The earlier four-file profile review can be reproduced with `python tools/export_profile.py <historical-commit> <new-output.zip>`. That archive covered the profile, generated envelope, public signer certificate and digest manifest. The CLI release includes the runtime, qualification fixtures and license.

## Qualification and promotion

| Evidence | Result |
| --- | --- |
| [Public install receipt](evidence/rc4-public-install.json) | An anonymous client verified four assets and the 17-file source archive. Two fresh Windows environments recovered identical bytes. A changed envelope exited 2 and created no plaintext. |
| [Platform receipt](evidence/rc4-platforms.json) | The Ubuntu wheel and source installs passed both Bouncy Castle exchange directions and 11 refusal controls per pairing. Windows and Ubuntu exchanged binary files in both directions on one physical workstation. |
| [Hosted replay](https://github.com/AetherAi4/Protocol-Q/actions/runs/47244703222) | GitHub's account billing lock prevented all three jobs from starting. Native macOS and independent hosted results remain open. |
| [Independent operator handoff](release/replay-rc4.md) | A two-person exchange on separate machines remains open. The guide specifies the expected payload digests, refusal results and setup observations. |
