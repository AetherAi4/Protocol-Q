# Offline SDK preview rehearsal

**Independent Windows and Linux evidence is pending.** This handoff covers the
Python SDK wheel and unsigned .NET preview built from
`06f29efdf56f0bc94924b3f4ddf527fb2ab53313`. The RC4 export, v2 acceptance
matrix, provider pins and defaults are unchanged. Do not publish these packages.

## Prepare once on Windows x64

Use an authenticated checkout containing this handoff and the source commit.
The builder reads the source from Git. It stages only the named tests, their
synthetic inventory and public detached vectors, the Windows rehearsal helper
and the .NET consumer. Keep the transfer directory separate from the trusted
runner. Use a new output path.

The reference build used CPython 3.12.10, pip 26.3, setuptools 84.2.1, wheel
0.48.0, packaging 26.4, Git 2.52.0.windows.1 and .NET SDK 10.0.405. The build environment
and compiler are trusted inputs. Packages for both operating systems come
from the exact URLs and SHA-256 values in [wheels.json](wheels.json).
For a disconnected build supply a directory of those exact wheels after
`--cache`. No index is used for the source build.

```sh
python -I release/sdk/build.py ../sdk-kit
```

The reference build ran on Windows. Transfer its unchanged output to both
systems. Linux builds may have different wheel metadata or compiler output.
A locally rebuilt artifact with a different digest is ineligible for this
rehearsal. Keep the approved artifact set together.

The builder normalizes ZIP metadata on the unsigned NuGet archive and check
fixtures. It compares all 19 filenames and digests against
[candidate.json](candidate.json) before copying. A mismatch stops preparation.
Do not regenerate pins on a replay host. Send the same directory to both
operators by approved offline media. Communicate the trusted revision and
these hashes independently of that media.

| Trusted input | SHA-256 |
| --- | --- |
| candidate.json | `7d506ad7fdf32c0d82462902fb97addcde9d8bc3cfd61f227402cecfc3c24d72` |
| replay.py | `d951675f85d756c3c351a47109ec7e4bd9f991ac944d309e3666e8dfd72ec2d6` |

[Linux](linux.cdx.json) and [Windows](win32.cdx.json) CycloneDX 1.6 inventories
describe the installed preview packages, Python runtime dependencies and pytest
dependencies for each target. Each component identifies its artifact and hash.
The scope excludes OS libraries, vendored native subcomponents, interpreters,
bootstrap pip, compilers, optional extras and external providers. The test ZIP
and exercise script are pinned separately in the candidate manifest.

The local transfer ZIP for this build contains only the 19 files under
`sdk-kit/`. Its SHA-256 is
`5d72b06b1d2ffd2011b3622a52be3116f042117cdead55c68b29f762d0d9792e`.
This identifies the specific transfer container. The runner checks the
extracted files against the candidate hash above. Obtain the runner and
pins over a separate trusted channel.

## Run on two independent machines

Assign different operators outside the build environment to Windows x64 and
Linux x64 (glibc 2.28 or newer). Provide trusted CPython 3.12 with venv and
ensurepip, a .NET 10 SDK with local targeting packs, and OS support for
ML-DSA, ML-KEM and SHAKE256. Use disposable accounts, a private temporary
directory with restrictive permissions, and a filesystem supporting hard
links on Linux. Windows tests include explicit machine-scope DPAPI **test**
records. Never supply production identities, tokens or credentials.

Before scheduling a host, check the .NET runtime on that host. In a local
net10.0 console project, the following must print four True values. A
supported Python backend alone is insufficient for the .NET exchange.

```csharp
using System;
using System.Security.Cryptography;

Console.WriteLine($"{MLKem.IsSupported} {MLDsa.IsSupported} {Shake256.IsSupported} {AesGcm.IsSupported}");
```

Disconnect networking before installation and keep it disconnected until
the process exits. Record how isolation was enforced, the host and runtime
builds, provider versions, operator, UTC time and trusted revision separately.
The script cannot prove independence or network isolation. Run the verified
copy of replay.py next to the verified candidate.json, outside the transfer
directory. Use the following command on both hosts with the appropriate paths.

```sh
python -I release/sdk/replay.py ../sdk-kit --sha256 7d506ad7fdf32c0d82462902fb97addcde9d8bc3cfd61f227402cecfc3c24d72
```

Retain stdout as UTF-8 JSON only after exit zero. Save stderr and exit status
on failure. Use new paths for captures. The script verifies a private copy,
installs into a fresh venv with pip hash checking and no index, checks installed
dependencies, restores the exact NuGet version from the local directory with
a new cache and compares the consumer DLL byte for byte with the package.
Failures produce no success report. Unsupported providers remain blockers.

The selected tests cover pinned delivery, custody, passwords and keys, detached
signatures, signer history, legacy inventory and operator authentication.
Expect 103 tests on Linux and 110 on Windows, with zero skips. The Linux count
includes the new portable SID parsing test and awaits execution. The run excludes external OpenSSL cases, SARIF
schema validation and host-inapplicable cases. Hardware and optional integrations
are separate checks.

For each of the six suite, layout and PSK combinations, both SDKs must open the
other's file exactly. A changed envelope must give a .NET Input refusal with no
plaintext or stdout. Python refusal controls run in the installed tests.
Python native byte timings cover 0, 1,024 and 1,048,576 bytes. Each median uses
11 paired samples after one warm-up, measures wall time including key reads,
excludes identity creation and checks every recovery. Timings describe one
host and do not establish a performance guarantee.

## Local checks while hosted runners are unavailable

Use a clean checkout and trusted test dependencies. Stage the pinned provider
with tests/windows_provider.py or tests/posix_providers.py as in
[the native workflow](../../.github/workflows/native-matrix.yml). Set
PROTOCOL_Q_OPENSSL and PROTOCOL_Q_OPENSSL_SHA256 from that setup. Compile
tests/interop/CmsPeer.java with Java 21 and the three Bouncy Castle 1.87 JARs
after checking their SHA-256 against evidence/cms-interop.json. Set BC_CLASSPATH
to the class directory and those JARs. Run from the repository root.

```sh
python tools/local_sdk_checks.py
```

Save stdout as local evidence only after exit zero. The command runs the six
native modules with 300 configured fuzz examples, rejects skips and missing
peer directions, then runs both inventory output modes and checks the SARIF
version and findings. Check the recorded revision and tracked changes before
review. Also run the quickstart using tools/quickstart_replay.py with
docs/quickstart.md and --install-from pointing to the kit wheel. Keep each
run's receipt. These checks cannot confer a hosted status, run another
operating system, or replace the v2 offline acceptance or installed SDK tests.

## Review

```sh
python -I release/sdk/review.py linux.json windows.json
```

Review checks report structure, platform pair, candidate, runner and DLL hashes,
counts, interop outcomes and timings. Its output is a pair of report hashes.
The reports are unsigned. Independently authenticate each operator's record,
match its report digest, check disconnection and machine separation, and retain
failures alongside reruns. Never substitute the [historical Linux run](../../evidence/sdk-linux-local.json)
for an independent result. Record the [two-account Windows drill](../../docs/windows-custody.md)
and [physical token transfer](../../docs/token-custody.md) separately. Neither
is established by this replay. No automatic promotion follows any of these steps.
