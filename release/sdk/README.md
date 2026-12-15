# Offline SDK preview rehearsal

> **Historical build only.** The pinned wheel predates the Windows account
> ACL correction. Do not use this kit for release approval. Rebuild from
> the corrected revision, review new hashes and SBOMs, then repeat both
> independent runs. Keep the original measurements tied to their source.

**Independent Windows and Linux evidence is pending.** This handoff covers the
Python SDK wheel and unsigned .NET preview built from
`d06b0ecb63787011def715eb016f33270a50bd67`. The RC4 export, v2 acceptance
matrix, provider pins and defaults are unchanged. Do not publish these packages.

## Prepare once on Linux x64

Use an authenticated checkout containing this handoff and the source commit.
The builder reads the source from Git. It stages only the named tests, their
synthetic inventory and public detached vectors, the Windows rehearsal helper
and the .NET consumer. Keep the transfer directory separate from the trusted
runner. Use a new output path.

The reference build used CPython 3.12.16, pip 26.3, setuptools 84.2.1, wheel
0.48.0, packaging 26.4, Git 2.56.1 and .NET SDK 10.0.405. The build environment
and compiler are trusted inputs. Packages for both operating systems come
from the exact URLs and SHA-256 values in [wheels.json](wheels.json).
For a disconnected build supply a directory of those exact wheels after
`--cache`. No index is used for the source build.

```sh
python -I release/sdk/build.py ../sdk-kit
```

The builder normalizes ZIP metadata on the unsigned NuGet archive and check
fixtures. It compares all 19 filenames and digests against
[candidate.json](candidate.json) before copying. A mismatch stops preparation.
Do not regenerate pins on a replay host. Send the same directory to both
operators by approved offline media. Communicate the trusted revision and
these hashes independently of that media.

| Trusted input | SHA-256 |
| --- | --- |
| candidate.json | `eaa5e7128cc4526dc83c7426ea1dbfdb1c22eba8d48c238afe44c515a5f7979b` |
| replay.py | `9aca348adae1d50aae815099a3414b211cf28d2ce0208143d2f8f1c112261ad8` |

[Linux](linux.cdx.json) and [Windows](win32.cdx.json) CycloneDX 1.6 inventories
describe the installed preview packages, Python runtime dependencies and pytest
dependencies for each target. Each component identifies its artifact and hash.
The scope excludes OS libraries, vendored native subcomponents, interpreters,
bootstrap pip, compilers, optional extras and external providers. The test ZIP
and exercise script are pinned separately in the candidate manifest.

## Run on two independent machines

Assign different operators outside the build environment to Windows x64 and
Linux x64 (glibc 2.28 or newer). Provide trusted CPython 3.12 with venv and
ensurepip, a .NET 10 SDK with local targeting packs, and OS support for
ML-DSA, ML-KEM and SHAKE256. Use disposable accounts, a private temporary
directory with restrictive permissions, and a filesystem supporting hard
links on Linux. Windows tests include explicit machine-scope DPAPI **test**
records. Never supply production identities, tokens or credentials.

Disconnect networking before installation and keep it disconnected until
the process exits. Record how isolation was enforced, the host and runtime
builds, provider versions, operator, UTC time and trusted revision separately.
The script cannot prove independence or network isolation. Run the verified
copy of replay.py next to the verified candidate.json, outside the transfer
directory. Use the following command on both hosts with the appropriate paths.

```sh
python -I release/sdk/replay.py ../sdk-kit --sha256 eaa5e7128cc4526dc83c7426ea1dbfdb1c22eba8d48c238afe44c515a5f7979b
```

Retain stdout as UTF-8 JSON only after exit zero. Save stderr and exit status
on failure. Use new paths for captures. The script verifies a private copy,
installs into a fresh venv with pip hash checking and no index, checks installed
dependencies, restores the exact NuGet version from the local directory with
a new cache and compares the consumer DLL byte for byte with the package.
Failures produce no success report. Unsupported providers remain blockers.

The selected tests cover pinned delivery, custody, passwords and keys, detached
signatures, signer history, legacy inventory and operator authentication.
Expect 102 tests on Linux and 106 on Windows, with zero skips. The Windows count
is a collection expectation. The run excludes external OpenSSL cases, SARIF
schema validation and host-inapplicable cases. Hardware and optional integrations
are separate checks.

For each of the six suite, layout and PSK combinations, both SDKs must open the
other's file exactly. A changed envelope must give a .NET Input refusal with no
plaintext or stdout. Python refusal controls run in the installed tests.
Python native byte timings cover 0, 1,024 and 1,048,576 bytes. Each median uses
11 paired samples after one warm-up, measures wall time including key reads,
excludes identity creation and checks every recovery. Timings describe one
host and do not establish a performance guarantee.

## Review

```sh
python -I release/sdk/review.py linux.json windows.json
```

Review checks report structure, platform pair, candidate, runner and DLL hashes,
counts, interop outcomes and timings. Its output is a pair of report hashes.
The reports are unsigned. Independently authenticate each operator's record,
match its report digest, check disconnection and machine separation, and retain
failures alongside reruns. Never substitute the [local run](../../evidence/sdk-linux-local.json)
for an independent result. Record the [two-account Windows drill](../../docs/windows-custody.md)
and [physical token transfer](../../docs/token-custody.md) separately. Neither
is established by this replay. No automatic promotion follows any of these steps.
