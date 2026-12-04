# Protocol-Q v2 candidate

This source snapshot is for review. It adds the opt-in `--profile v2` to the standalone CLI. Select the same profile for `seal` and `open` and independently authenticate both DER certificate fingerprints. The file operation writes to a fresh destination and requires a filesystem with hard links.

See [the v2 wire profile](PROFILE-v2.md) and [acceptance matrix](acceptance-v2.md). The [RC4 walkthrough](https://github.com/AetherAi4/Protocol-Q/blob/v0.1.0rc4/README.md) covers key generation, pin authentication and provider setup. For this candidate add `--profile v2` to its seal and open commands. The existing RC4 download remains the v1 preview.

[License](LICENSE) · [Distribution notices](RIGHTS.md)
