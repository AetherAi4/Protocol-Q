# SDK and custody work log

Base fb7610f571b61287d5e982ba0f2f11160920b842. No release or independent qualification.

## Q01 — Linux, 2026-12-14

Added [pinned byte and file delivery](../docs/sdk.md) with a shared policy path and
typed refusals. Disposable ML-DSA and ML-KEM identities exercised both layouts,
v1 and cnsa2 suites, and v2 with and without the PSK layer. Refusals cover both
pins, floor, corruption, missing/wrong keys, PSK downgrade, bounds, provider timeout
and output collision. No provider qualification range or wire profile changed.

Python 3.12.16, cryptography 50.0.0, OpenSSL 4.1.1 from tests/posix_providers.py
(executable SHA-256 f0f4455234f31bafcd8403268be265004859d2aa3ac9795d886680d6811809da).
Export the script's provider variables and set PYTHONPATH to the checkout root for CLI subprocesses.

- python -m pytest -q tests/test_sdk.py — 16 passed.
- python -m pytest -q -rs --ignore=tests/test_sdk.py — 245 passed, 6 skipped
  (3 optional IBM/Qiskit, 1 SARIF schema, 2 Bouncy Castle). Two warnings from
  anyio's pytest plugin and the existing FFDH fixture.

Next is Q03 Windows custody, followed by Q02, Q05, Q04, Q07, Q06, Q09, Q08 and Q10.
Windows, hardware and independent offline qualification remain unverified.

## Q03 — Windows custody preview, 2026-12-14

[Migration and recovery instructions](../docs/windows-custody.md). Added opt-in
CurrentUser protection for identities and PSKs, explicit LocalMachine scope, record
pins, purpose binding and readback before publication. Recovery yields bytes.
The existing CLI and SDK still use private key paths.

Linux custody tests (python -m pytest -q -rs tests/test_custody.py) passed 8 and
skipped 3 Windows-only cases. Policy tests used a process-local substitute. The
ctypes contract test inspected buffer handling and flags with simulated calls.
None of these establishes DPAPI operation or isolation between Windows accounts.

GitHub reported failures for Q01 commit a387520 in [Windows qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49290060310)
and [native matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49290060542).
Job steps were unavailable and the qualification log returned HTTP 404. Cause unknown.

Remaining Q03 work includes live Windows PSK and identity recovery, a second-account
CurrentUser refusal and approved machine-scope test, and integration of protected
identities into delivery without persistent plaintext export. Keep slh192 custody
unsupported until the provider-specific key checks are implemented and exercised.

Combined Linux regression with the Q01 environment above, python -m pytest -q -rs,
passed 269 with 9 skips (the same 6 optional cases plus 3 live Windows tests)
and 2 warnings in 75.79 seconds.

## Q03 — Protected delivery and Windows rehearsal, 2026-12-14

Based on 88189c9. Native SDK file and byte operations now accept ProtectedIdentity
references. The selected key is parsed in memory after the record, bundle and
exact pinned leaf are checked. Opening verifies the signed envelope before
recovering the recipient identity. ProtectedPSK resolves the exact v2 secret.
No CLI defaults, pins or profile definitions changed.

Tests used disposable keys and a simulated DPAPI call on Linux. They removed
plaintext fixture sources before the protected round trips, exercised both scopes,
layouts and native suites, and checked interoperability in both directions with
the pinned OpenSSL 4.1.1 provider using its normal file keys. Negative controls
covered reissued leaves with the same key, wrong roles, damaged records, signature
and suite refusals before unprotection, missing files, unpinned calls, backend
substitution, and absent output on refusal. The new two-account check also ran
through prepare, owner, other and an output collision with simulated accounts
and protection. Linux refused the live command without creating a fixture.

The previous commit's [Windows run](https://github.com/AetherAi4/Protocol-Q/actions/runs/49290624181)
and [matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49290624264) reported failure
without job steps or retrievable Windows logs. No Windows pass inferred.

Remaining Q03 evidence requires Windows with DPAPI and two disposable accounts on
the same host. Run the Windows cases in tests/test_custody.py and the
[two-account rehearsal](../docs/windows-custody.md#two-account-windows-rehearsal).
Retain the common fixture digest and all three phase results. Both CurrentUser
records must refuse under the second SID and both explicit LocalMachine fixtures
must recover. Protected identities are native-only. No slh192, hardware or
independent release result is claimed. Q02 is the next implementation lane.

Final Linux regression using the Q01 provider environment above, python -m pytest
-q -rs, passed 282 with 12 skips and 2 warnings in 87.94 seconds. Skips were
6 Windows DPAPI, 3 optional IBM/Qiskit, 2 Bouncy Castle and 1 SARIF schema.

## Q02 — Domain-separated keys and password storage, 2026-12-14

Based on d7705d9. Added [opt-in Python APIs](../docs/password-keys.md) for
domain-separated native v1 and cnsa2 identities, 32-byte PSKs, password-encrypted
identity and PSK records, and password verification. Each identity is one sealed
file including the public bundle. The native SDK checks both pinned leaves and
the record pin and unlocks the requested role in memory. Existing keygen, DPAPI,
wire profiles and CLI defaults remain unchanged.

Storage choices for this preview are HKDF-SHA-512 with distinct suite, role and
algorithm labels, Argon2id v19 with 64 MiB, three passes and four lanes, and
AES-256-GCM with authenticated version and purpose. Password verifiers use PHC
encoding. A verifier cannot serve as the encryption key. Record costs are fixed.

Linux test environment used Python 3.12.16, cryptography 50.0.0 and the same
pinned OpenSSL 4.1.1 executable as Q01. Disposable tests compare the five
generated outputs against HMAC extract and expand under identical test entropy.
The PHC fixture and the Argon2id key for the fixed PSK vector were generated
with argon2-cffi 25.1.0 in a separate local test directory. AES-GCM used
cryptography. This is a local component cross-check, with no independent
qualification claim.

Built a local wheel with pip wheel --no-deps --no-build-isolation, installed it
with --no-index --no-deps into a separate directory, copied only test_keys.py
there and unset PYTHONPATH. All 10 Q02 tests passed from the installed package.
Controls included wrong passwords, record relabeling and tampering, cost changes,
invalid pins, unavailable KDF, failed readback, output collision and no output on
refused delivery. No package was published.

Q03 still requires the Windows evidence above. The [qualification run](https://github.com/AetherAi4/Protocol-Q/actions/runs/49301714842)
and [native matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49301714821)
for d7705d9 remain failed. Windows and non-Linux password record interoperability
are unverified. Q05 purpose-bound detached signatures and manifest receipts are next.

Final python -m pytest -q -rs regression passed 292 with 12 skips and 2 warnings
in 107.19 seconds. Skips covered 6 Windows DPAPI, 3 IBM/Qiskit, 2 Bouncy Castle
and 1 SARIF schema case.

## Q05 — Detached signatures and manifest receipts, 2026-12-14

Based on 3b734c1. [SignaturePolicy and encoding](../docs/detached-signatures.md)
require a caller-pinned signing certificate, purpose and exact suite. Content
and manifest signatures use distinct ML-DSA contexts. The manifest API reconstructs
the entire labeled set from application-supplied bytes or files before returning
success. File publication shares the delivery staging routine. CMS profiles,
CLI defaults and tools/evidence_sig.py are unchanged.

The local Linux run used Python 3.12.16, cryptography 50.0.0 and the Q01 pinned
OpenSSL 4.1.1 executable. Disposable identities covered ML-DSA-65 and ML-DSA-87.
OpenSSL pkeyutl checked Python signatures and Python checked OpenSSL signatures
for both content and manifest claims under both suites. The checks included
wrong contexts, wrong pins, wrong keys and purposes, duplicate or altered claims,
content versus manifest confusion, changed artifact sets and existing outputs.
The password identity path used the real local KDF. The DPAPI call was simulated.

- python -m pytest -q tests/test_signatures.py — 14 passed from the checkout.
- Built a wheel locally with pip wheel --no-deps --no-build-isolation and installed
  it with --no-index --no-deps into a separate directory. With PYTHONPATH unset,
  14 focused tests passed there against the installed modules.
- [Fixed vectors](../fixtures/detached) contain public certificates and signed
  test data only. Their JSON file digests are pinned in tests/test_signatures.py.

The [qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49314100065)
and [matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49314100232)
runs for 3b734c1 reported failure. Q03 still requires live Windows and two-account
evidence. No independent release, hardware or .NET result is claimed. Q04 rotation,
revocation and historical verification are next. Q05 establishes cryptographic
validity against the supplied pin. It supplies no trusted signing time or history.

Final python -m pytest -q -rs passed 306 with 12 skips and 2 warnings in 105.59
seconds. Skips covered 6 Windows DPAPI, 3 IBM/Qiskit, 2 Bouncy Castle and 1 SARIF
schema case. A separate mutation check verified both original vectors and then
XORed one byte at a time with 0x01, restoring each byte before the next trial.
SignatureRefused was raised for 4761/4761 content and 6526/6526 manifest receipt
changes. This checks one bit per byte, not every possible mutation.

## Q04 — Signer rotation and historical verification, 2026-12-14

Based on 35517d4. [SignerHistory](../docs/signer-history.md) adds an opt-in
authority check for Q05 content, files and manifests. Rotation rejects key
reuse across reissued certificates. Revocation never restores a retired signer.
A historical result requires a prior verified observation of the exact receipt
under the then-active pin, fresh cryptographic verification and matching inputs.
The result preserves today's signer status. There is no trusted time claim.

The application must protect and advance the latest snapshot SHA-256 separately,
serialize updates and check current authority at each decision. A previously
trusted prefix can also be required at reload. This scope does not rotate
delivery channels, encryption keys or PSKs. Wire profiles and defaults are unchanged.

Local Linux with the Q01 pinned OpenSSL 4.1.1, Python 3.12.16 and cryptography
50.0.0, using disposable native v1 and cnsa2 identities:

- python -m pytest -q tests/test_history.py tests/test_signatures.py — 23 passed.
- Local wheel built with pip wheel --no-deps --no-build-isolation --no-index,
  installed using --no-index --no-deps in a separate directory. With PYTHONPATH
  unset, 9 history tests passed there using test_history.py and native_helpers.py.
- The last test enumerates 37,448 sequences of one through five events against
  a local set model with two leaf pins, two keys and one receipt. All decisions
  matched and all 108 accepted histories round-tripped. This is bounded local
  testing. Other cases cover fork and rollback checks, reissued keys, changed
  artifacts, new signatures on old data, output refusal and revocation capacity.

The [public qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49328495301)
and [native matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49328495323)
for 35517d4 failed. All three failed job log requests returned HTTP 404.
Q03 still requires the live Windows tests and two-account evidence above.
Q07 is next. No dotnet executable was found locally. NuGet build and Python
interop, Q06, Q09, Q08 and independent Q10 qualification remain outstanding.

The full python -m pytest -q -rs run collected before adding the final sequence
test passed 314 with 12 skips and 2 warnings in 110.26 seconds. Skips covered
6 Windows DPAPI, 3 IBM/Qiskit, 2 Bouncy Castle and 1 SARIF schema case. Both
focused runs above included the final sequence test.

## Q07 — .NET SDK and installed NuGet interop, 2026-12-14

Based on c86a0e8. [Aether.ProtocolQ](../dotnet/README.md) is a .NET 10 preview
for pinned CMS file and memory delivery. The library uses .NET primitives,
including experimental PQ key import/export APIs, and a four-block RFC 3394
wrap implementation. There is no Python subprocess in the library. The Python
implementation, suite defaults, CMS profiles and existing pins are unchanged.

Local Debian 13 x86-64 with system OpenSSL 3.5.10, .NET runtime 10.0.16,
Python 3.12.16, cryptography 50.0.0 and the Q01 OpenSSL 4.1.1 executable for
the explicit Python provider checks. Downloaded the linux-x64 SDK 10.0.405
from builds.dotnet.microsoft.com and checked its archive against the SHA-512
in Microsoft's dotnet/release-metadata/10.0/releases.json before extraction.

- dotnet pack dotnet/Aether.ProtocolQ -c Release -o build/local-feed --no-restore
  after restore produced Aether.ProtocolQ.0.2.0-preview.1.nupkg. Local package
  SHA-256 ac9d0f7ea1d68c636d204790c760863ff12316af4553854dfd6cbeaf442f921a.
  The archive held the DLL, README and NuGet metadata only. This digest identifies
  one build. No reproducibility claim or package upload.
- PROTOCOL_Q_DOTNET=1 python -m pytest -q tests/test_dotnet.py -rs passed 12.
  The test packs in a separate directory, restores the exact version from a
  temporary feed with a fresh cache and checks the loaded project's DLL against
  the archive. Disposable Python native identities exercised both directions
  over v1 and cnsa2, each with layout v1, v2 and v2 with a PSK. Python's
  pinned OpenSSL provider also opened .NET v2 output for both suites.
- Refusals exercised both pins, floor, layout, wrong keys, missing, extra or wrong
  PSK, malformed and truncated DER, invalid signature before key access, signed
  bad frame fields, damaged wrapped key and GCM tag, oversized inputs, multiple
  PEM blocks and collisions. The v2 PSK limit case accepted 16,768,964 bytes
  and refused 16,768,965 with a 1,024-byte PSK.
- A separate temporary C# consumer of the package above verified two fresh
  Python v2 messages containing the five bytes "check". It flipped bit 0 at
  each envelope byte in turn, restoring the byte before the next call.
  OpenBytes returned an Input refusal for 4,960/4,960 v1 changes and
  6,758/6,758 cnsa2 changes. This samples one bit per byte.

The .NET reader targets the native Python DER subset described in the README.
Other CMS variants, slh192, protected private key records, Windows and non-Linux
.NET operation remain unverified or unsupported. The [public qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49341522603)
and [native matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49341522667)
for c86a0e8 failed. Live two-account Q03 Windows evidence is still needed.
Q06 legacy inventory and SARIF is next, then Q09, Q08 and Q10. No hardware
or independent release result is claimed.

Final Linux regression with the provider environment above and PROTOCOL_Q_DOTNET=1,
python -m pytest -q -rs, passed 327 with 12 skips and 2 warnings in 132.85 seconds.
Skips were 6 live Windows DPAPI, 3 IBM/Qiskit, 2 Bouncy Castle and 1 SARIF schema.

## Q06 — Legacy crypto inventory and SARIF, 2026-12-14

[designed] Based on 63132f4. The [opt-in migration report](../docs/legacy-inventory.md)
uses separate rules for classical subject keys, certificate signatures and
inspection gaps. It preserves the existing CNSA classifier, profiles and
Action defaults. Public OpenSSH entries are located by line. Protocol-Q
password and DPAPI markers are reported without attempting recovery.
The legacy gate returns 1 after a completed report with classical matches.
A read error or destination collision refuses the report with status 2.

[measured] [Local receipt](legacy-inventory.json) on Linux x86-64 with Python
3.12.16, cryptography 50.0.0 and jsonschema 4.26.0. The local SARIF 2.1.0
schema matched SchemaStore blob a84f8ed002a68052d25256f35a157ee944cc4e6a.
The migration report passed Draft 7 validation with format checking.

- python -m protocol_q inventory fixtures/inventory --legacy-sarif produced
  33 classical key occurrences (24 distinct public keys), 15 certificate
  signatures and 7 inspection gaps. Checkout and installed wheel output matched.
- Built with pip wheel --no-deps --no-build-isolation --no-index, installed to
  a separate directory with --no-index --no-deps, copied the two inventory test
  files, synthetic corpus and rules, then unset PYTHONPATH. With the schema
  configured, python -m pytest -q -rs tests passed 27 with 2 warnings.
- python tools/score_inventory.py with a temporary receipt scored 50 correct,
  0 misclassified. Compared stdout on the corpus against inventory.py from
  63132f4 with the same rules. Table, --json and --sarif were byte identical.

[open] Hosted SARIF display remains unverified. No results were uploaded.
The [qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49354568327)
and [matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49354568322)
for 63132f4 failed. The Q03 Windows rehearsal and non-Linux .NET checks
remain open. Q09 hardware and cross-platform custody is next, followed by
Q08 and Q10. No hardware or independent qualification claim.

[measured] Final python -m pytest -q -rs with the pinned Q01 providers, the
Q07 .NET SDK, PROTOCOL_Q_DOTNET=1 and PROTOCOL_Q_SARIF_SCHEMA set passed
339 with 11 skips and 2 warnings in 102.33 seconds. Skips covered 6 Windows
DPAPI, 3 IBM/Qiskit and 2 Bouncy Castle cases.

## Q09 — PKCS#11 custody preview, 2026-12-14

Based on a056532. [Configuration and portable rehearsal](../docs/token-custody.md).
An opt-in token module protects each record's random data key using a dedicated
AES-256 key. The native Python backend still handles identity and PSK plaintext
in host memory. No device-resident PQ operation is claimed. The default policy
requires a reported hardware slot. Software tests require an explicit separate
policy. The slot flag does not attest hardware. No wire profile, CLI delivery
default, peer pin or installed dependency requirement changed for existing users.

Local Linux x86-64, CPython 3.12.16, cryptography 50.0.0, python-pkcs11 0.10.1
and asn1crypto 1.5.1. Verified Debian trixie InRelease with sqv and the Debian
archive keyring, checked the Packages.xz digest, then checked and extracted
the two 2.6.1-3 amd64 packages to a temporary tool directory.

- libsofthsm2 package SHA-256 4931f3edf4d41da0938d24db121a9e4be4be1dbc3cd475b45a86a65c6a9f8af3
- softhsm2 package SHA-256 a70c3f46f4ab7b4ed7857217c8f429f1665e2f133d113c41d3994ab2662c3d6c
- python -m pytest -q -W error::pytest.PytestUnraisableExceptionWarning tests/test_token_custody.py
  passed 13 with the two pinned binary paths configured. An earlier duplicate-ID
  case exposed an unfinished search during logout. Explicit search closure removed
  that warning. The final focused run had only the existing anyio plugin warning.
- Built with pip wheel --no-deps --no-build-isolation --no-index and installed
  separately using --no-index --no-deps. The SDK imported without pkcs11.
  After adding the two optional dependencies, the 13 tests passed again with
  PYTHONPATH unset using the installed modules and copied fixture helpers.
- Tests covered both suites and layouts, PSK and plain delivery, detached content
  and manifests, migration, rewrap, cross-process recovery, empty store, slot
  mismatch, wrong pins, duplicate and unsuitable token keys, changed authenticated
  layers, no output on refusal and no automatic fallback.
- [Two local CLI processes](token-rehearsal.json) prepared and verified the same
  disposable cnsa2 v2 package on one Linux host with SoftHSM. The lab token,
  credentials and encrypted exchange were ephemeral. Only receipts were retained.

Physical and cross-platform evidence remains open. Use a dedicated disposable
token with a qualifying AES key, trusted platform module digests and independently
verified device provenance. Run prepare on one OS and verify on another with the
same device, compare pinned fixture digests and retain missing-token and altered-pin
controls. The Q03 Windows account rehearsal, non-Linux .NET checks and hosted SARIF
display also remain open. The [qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49366502259)
and [matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49366502516)
for a056532 failed. Q08 replay-safe operator authentication is the next
implementation lane, followed by Q10 independent offline qualification.

Final python -m pytest -q -rs -W error::pytest.PytestUnraisableExceptionWarning
with Q01 providers, Q07 .NET, the Q06 schema and SoftHSM enabled passed 352
with 11 skips and 2 warnings in 117.84 seconds. Skips covered 6 live Windows
DPAPI, 3 optional IBM/Qiskit and 2 Bouncy Castle cases.

## Q08 — RFC 6238 operator authentication, 2026-12-14

Based on 15c0c3c. [Opt-in Python gate and recovery model](../docs/operator-auth.md).
Use one owner-controlled local SQLite authority per verifier. The gate consumes
the step before the protected callback and refuses missing or mismatched state.
The local policy defaults to eight digits, SHA-256, 30 seconds, current step only.
It permits an explicit one-step delay and limits an operator to five failed
code comparisons per server step. Enrollment consumes its proof. Revocation
retires the seed. Password and token records bind a separate operator purpose.
No delivery profiles, pins, CLI flags or authentication defaults changed.

The database ID and authenticated operator rows do not prevent replay after
restoring an older intact database or creating independent copies. Protect and
serialize access to a single current database. On loss, retire the affected
factors and provision fresh seeds. The application owns authorization and
must route every protected call through the gate.

Local Linux x86-64, CPython 3.12.16, SQLite 3.55.0, cryptography 50.0.0 and
Q09's disposable SoftHSM configuration. Only public test vectors and transient
fixture material were used.

- python -m pytest -q tests/test_operator_auth.py tests/test_token_custody.py
  passed 47 with one anyio warning. Included all 18 [RFC 6238 Appendix B](https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B)
  rows, rollover and rollback, counters past 32 bits, malformed digits, rate
  limits, policy changes, tampered state, key rewrap, revocation during a prompt,
  simulated commit failure and no signing output on refusal.
- Built with pip wheel --no-deps --no-build-isolation --no-index and installed
  separately using --no-index --no-deps. With PYTHONPATH unset the module
  imported before adding the optional token dependencies. With them installed,
  the same 47 tests passed against the installed wheel in 3.17 seconds.
- Ten additional installed runs of test_concurrent_processes_and_restart each
  started eight ready workers on one code. One callback wrote a marker and
  exited immediately, seven attempts were denied, and a fresh process was denied.
- The installed counter calculation matched cryptography HOTP on 6,000 cases.
  Each hash and digit combination used steps 0, 1, 2^31-1, 2^31, 2^32-1, 2^32,
  2^63-1 and 993 counters from Random(6238).randrange(2**63). This is a local
  component comparison, not independent qualification.

The prior [qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49378825591)
and [matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49378825669)
for 15c0c3c failed. Live Windows DPAPI, physical token and second-OS checks
remain open. Q10 is next. Build the offline candidate, SBOM and benchmarks
separately from the pinned RC4 export. Independent Windows and Linux runs
on the exact candidate artifacts are still required.

Final python -m pytest -q -rs -W error::pytest.PytestUnraisableExceptionWarning
with Q01 providers, Q07 .NET, the Q06 schema and Q09 SoftHSM enabled passed
386 with 11 skips and 2 warnings in 103.51 seconds. Skips covered 6 live
Windows DPAPI, 3 optional IBM/Qiskit and 2 Bouncy Castle cases.

## Q10 — Local SDK rehearsal, 2026-12-14

[Offline handoff and review procedure](../release/sdk/README.md) for SDK source
`d06b0ecb63787011def715eb016f33270a50bd67`. This is a local preview.
Independent qualification and release approval remain open. No CLI release
export, provider pin, wire profile or runtime default changed.

- Rebuilt the 19-file [candidate](../release/sdk/candidate.json) on Linux x64
  with CPython 3.12.16 and .NET SDK 10.0.405. The cached UTC and Los Angeles
  builds matched byte for byte after normalizing the two ZIP containers.
  A third build fetched the locked wheels directly and reproduced the same
  inventory. A fourth build with cached wheels and the socket restrictions
  described below also matched. Candidate SHA-256
  `eaa5e7128cc4526dc83c7426ea1dbfdb1c22eba8d48c238afe44c515a5f7979b`.
  No wheel, NuGet package or key material was committed or published.
- Both package SBOMs passed jsonschema Draft7Validator with the CycloneDX
  [1.6 schema](https://cyclonedx.org/schema/bom-1.6.schema.json), SHA-256
  `1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f`.
  Linux has 12 components and Windows has 13 including colorama. See the
  handoff for the package inventory boundary.
- [Local Linux results](sdk-linux-local.json) came from a fresh venv and
  empty NuGet cache, pip hash checking, no index, one local feed and the
  packaged DLL comparison. The host denied unshare -n. A local libseccomp
  wrapper denied socket creation for AF_INET, AF_INET6 and AF_PACKET with
  EPERM before replay, checked IPv4 and IPv6 denial and inherited the filter
  into subprocesses. This is process-level restriction on the build host.
  It does not demonstrate independent or physically disconnected execution.
- 102 installed tests passed with no skips in the documented selection.
  All six combinations passed file exchange in both directions and rejected
  modified envelopes with no .NET output. The 18 Python memory cases each
  passed 11 measured round trips after one warm-up. For 1 MiB the six
  median seal times ranged from 20.36 to 29.78 ms and median opens from
  23.66 to 32.52 ms. These measurements have no release threshold.
- Nine CLI controls produced nonzero exit and zero stdout. They used a
  wrong candidate pin, changed wheel, NuGet, exercise, test ZIP and Windows
  SBOM, plus an extra file, a missing file and a symlink. Review also
  rejected the local Linux report in both host slots with zero stdout.
  python -m pytest -q tests/test_sdk_release.py passed all 12 tests.

The prior [qualification](https://github.com/AetherAi4/Protocol-Q/actions/runs/49391241230)
and [matrix](https://github.com/AetherAi4/Protocol-Q/actions/runs/49391241245)
for d06b0ec failed. The queried native and Ubuntu job logs returned 404.
There is no hosted qualification result to rely on.

Remaining requirements before claiming support or independent qualification

1. Independent operators on separate disconnected Windows x64 and Linux x64
   hosts must run the identical pinned kit. Retain both reports and authenticated
   records of participants, host builds, isolation and artifact verification.
   The expected 106 Windows tests were counted by collection only.
2. Run the [DPAPI drill](../docs/windows-custody.md) on one Windows host with
   two disposable accounts. Retain prepare, owner and other-account results
   proving CurrentUser refusal and explicitly allowed machine recovery.
3. Run the [token drill](../docs/token-custody.md) with a disposable physical
   token key and pinned modules across two OSes. Retain matching exchange
   digests, missing-device and wrong-digest results and independent provenance.
   SoftHSM remains the only exercised token backend.

Final checkout regression with the Q01 providers, Q07 .NET, Q06 SARIF schema,
Q09 SoftHSM and both Java peer directions enabled ran
`python -m pytest -q -rs -W error::pytest.PytestUnraisableExceptionWarning`.
400 passed, 9 skipped and 2 warnings in 97.49 seconds. Skips were 6 live
Windows tests and 3 optional IBM/Qiskit tests. Warnings were anyio's pytest
plugin and the existing FFDH fixture. The Java peer used OpenJDK 21.0.13.1
and the three Bouncy Castle 1.87 JARs checked against cms-interop.json.
The separate wheel build warned about the existing setuptools license-files
setting. No change to the pinned source was made.

## Q03 — Live Windows account ACL correction, 2026-12-15

Windows NT 10.0.19045, CPython 3.12.10, cryptography 50.0.0 and pytest 9.2.0.
Checked out 09a7def in a disposable directory. Downloaded the 11 applicable
Windows dependency wheels, checked each SHA-256 against release/sdk/wheels.json
and installed from the local directory in a new venv. Used fresh --basetemp
directories after the default shared pytest directory denied access.

The process account differed from USERNAME. Six live Windows cases failed
because the old ACL made newly written files unreadable to the caller. The
replay runner also omits USERNAME entirely. Resolve the account SID with
the system whoami executable and set the explicit grant on the empty file
before writing any secret. Retain exclusive creation and remove failed outputs.

- python -m pytest -q -rs tests/test_private_acl.py tests/test_custody.py
  -k "windows_ or private_acl" with a new --basetemp passed 10, deselected 21.
  Six exercised native DPAPI including both scopes, migration, protected
  delivery and owner recovery across processes. Four tested ACL handling.
- The seven-module Windows selection from release/sdk/replay.py went from
  44 failures, 9 errors and 53 passes to 105 passes and one failure.
  The remaining failure was the Q08 worker readiness line ending.

This was one Windows account in a managed workspace. It establishes neither
second-account refusal nor independent offline qualification. Rebuild and
re-pin the candidate before independent replay. The old wheel lacks this fix.

## Q08 and Q10 — Windows regression, 2026-12-15

The Windows worker emitted CRLF on a byte pipe. Write the exact readiness
bytes and require the one-byte start signal before attempting a grant.
The test still requires one successful action, seven operator refusals,
a denied restart and a single marker. No runtime authentication policy changed.

- One initial focused attempt after the line ending change returned a replay
  state refusal (exit 3) instead of an operator refusal (exit 2) for a worker.
  Only one worker succeeded. Cause unconfirmed. The next isolated run passed
  and five additional runs with diagnostic logging on the error path passed.
- On the Q03 Windows setup above, the combined source checkout run passed
  110 tests, 14 deselected in 84.17 seconds. Command from the checkout root
  with a fresh private basetemp and the pinned Windows dependencies

~~~powershell
python -m pytest -q -rs tests/test_private_acl.py tests/test_sdk.py tests/test_custody.py tests/test_keys.py tests/test_signatures.py tests/test_history.py tests/test_legacy_inventory.py tests/test_operator_auth.py -k "not openssl and not test_schema_and_determinism and not test_no_plaintext_fallback and not test_no_links_or_special_files" --basetemp=<new-private-directory> --tb=short
~~~

This covers the 106 selected Python tests plus four ACL tests. No installed
candidate, NuGet, second account or physical device is claimed by this run.
WSL was disabled and dotnet --list-sdks returned no SDK. All four PR checks
failed on e4acb15. Keep PR #21 in draft pending working CI, the two-account
Windows drill, physical cross-OS token results and a new Linux build with
updated SBOMs and pins followed by independent disconnected Windows and Linux
runs. Preserve the prior reports as historical evidence.

## Q10 — Corrected candidate and local CI, 2026-12-15

Source 28b53b1e2bf7ed7e23577b38f1f59c54e122a576. GitHub check annotations
for [the PR](https://github.com/AetherAi4/Protocol-Q/pull/21) reported an
account billing lock before execution for all six jobs. Check runs
152155995201, 152155994792, 152155994753, 152155994350, 152155993764 and
152155993269 were queried directly. Do not infer any test result from them.

[Windows evidence](sdk-windows-local.json) and [handoff](../release/sdk/README.md)

- Two clean builds on Windows 10.0.19045 reproduced the same 19-file manifest
  791744334a76d8426d257aeea9db7664293a2031a1a671f335686f0e4160a0cf.
  The builder uses an explicit local-only NuGet configuration. The previous
  Linux wheel, DLL and benchmark receipt remain historical. Hashes for the
  new Python and NuGet packages and both regenerated SBOMs are in candidate.json.
- The isolated runner installed from the kit, verified the restored DLL
  and passed 110 selected Python tests before the first .NET seal failed.
  Exit 1, zero bytes of success output. A separate .NET 10.0.405 capability
  probe reported MLKem, MLDsa and Shake256 unsupported and AesGcm supported.
  No provider fallback. This is a connected local rehearsal.
- On the source revision with no tracked edits, tools/local_sdk_checks.py
  passed 101 native tests in 71.14 s, including both Bouncy Castle directions,
  with PROTOCOL_Q_FUZZ_EXAMPLES=300 and the pinned Windows OpenSSL 4.1.1.
  Java 21.0.13.1, Bouncy Castle 1.87 JAR hashes checked against cms-interop.json.
  Javac emitted an access warning closing the archive after producing the
  peer class. Both inventory formats ran and SARIF 2.1.0 had 71 results.
- The quickstart initially exited before transfer when a new PowerShell
  session had no LASTEXITCODE after activation. Initializing it to zero
  retained the per-command failure checks. The corrected replay installed
  the wheel with a local wheelhouse and recovered exact bytes in five
  commands per person. The release gate suite passed 13 tests.
- On the same host, both prepare and owner phases recovered all four
  DPAPI fixtures with digest
  c068828b34f075e612b7abbb6f3d7b9190b054acc0d82539faf30030417711b7.
  The other phase rejected the same SID before recovery. No second account
  or disposable physical token was available.

Open gates include the actual other-account check, cross-OS physical token
exchange, independent disconnected Windows and Linux reports on this exact
kit and review of local CI coverage. The local commands do not replicate
the hosted Linux v2 qualification or macOS runner and do not change branch
protection or hosted statuses. No package publication.

Both regenerated SBOMs passed the CycloneDX 1.6 schema from the specification
1.6 tag. The initial broader Windows checkout run reported 380 passed,
30 skipped and 4 failed in 334.47 s. Follow-up required for Windows mission
file permissions, subprocess SystemRoot forwarding, QR output encoding and
the missing NumPy test dependency. These results preclude release approval.

## Windows checkout follow-up, 2026-12-15

The SLH-DSA subprocess test filtered uppercase SYSTEMROOT out of its environment.
Preserve the existing allowlist case-insensitively on Windows. Resolve the
Windows private-file utilities from GetSystemDirectoryW, even when the
environment omits SystemRoot. Mission files now use the same exclusive,
owner-only private writer as keys. Check the actual protected Windows DACL
instead of interpreting Windows st_mode as POSIX permissions. Explicit UTF-8
for the QR test pipe carries block glyphs, and the test extra declares NumPy,
which the image decoder test imports.

With NumPy 2.3.5 installed, the focused suite covering test_private_acl,
test_commops, test_slh192_psk, test_fingerprint_words and test_custody
reported 108 passed, 2 skipped and one failure in 121.84 seconds. The
remaining failure was PowerShell failing to autoload Get-Acl during the
mission permission assertion. The revised assertion uses the .NET Framework
File.GetAccessControl API in Windows PowerShell. It still requires protected
access rules, exactly one grant and the process SID.

Repeated Windows setup-helper cancellations (1223) prevented the final
assertion rerun and full regression. The final test edit and test-extra
declaration are pending verification. Rebuild from this corrected source
after verification. The kit for 28b53b1 remains evidence for that revision
only. No independent or hosted success is claimed.

## Windows rebuild from 06f29ef, 2026-12-15

[Local results](sdk-windows-06f29ef.json) and [transfer instructions](../release/sdk/README.md).
The Windows session recovered. Verified Git source 06f29efdf56f0bc94924b3f4ddf527fb2ab53313.
The protected mission ACL regression passed on Windows 10 build 19045 with
CPython 3.12.10. The four failures from the previous broad checkout run
did not recur. Both builds used the cached dependencies and .NET SDK 10.0.405.

- Two fresh builds matched all 19 files. Rechecked all members of the
  local transfer ZIP against the manifest. New candidate SHA-256
  7d506ad7fdf32c0d82462902fb97addcde9d8bc3cfd61f227402cecfc3c24d72.
  Both updated inventories passed CycloneDX 1.6 Draft7 validation.
  The release gate suite passed 13 tests.
- Clean source local SDK checks passed 101 native tests, including both
  Bouncy Castle directions, with 300 configured fuzz examples. The inventory
  smoke test reported 71 SARIF results. The quickstart installed the new
  wheel using only the wheelhouse and recovered the exact payload.
- The DPAPI prepare and fresh owner processes both recovered all four records.
  The other-account command on the older fixture recognized the same SID and
  rejected the phase before recovery. This cannot establish cross-account
  protection. Transfer only the new fixture to a disposable second account
  on the same host. Its SHA-256 is
  d91db3b5a01c7c47a227d39f6118510ee1a11c6b918dfd87e8c83485ea5572f5.
- Overlapping checkout and installed runs each failed the eight-worker replay
  test. Each produced a single successful worker and two state refusals in
  place of two ordinary denials. The restart assertion was not reached in
  those failures. The checkout had 383 passes, one failure and 30 skips.
  The installed set had 109 passes and one failure. Eight isolated diagnostic
  reruns passed, retaining all assertions and printing exception details only
  on state refusal. The cause is unconfirmed. Preserve these failures.

The sequential checkout rerun passed 384 with 30 skips and one warning
in 190.81 seconds. The separate installed replay then passed all 110
selected Python tests and verified the NuGet consumer DLL. It exited 1 on
the first .NET seal and wrote zero report bytes. The .NET 10.0.405 probe
on Windows 10.0.19045 returned False for MLKem, MLDsa and Shake256 and
True for AesGcm. No fallback or success claim.

Still required before merge

1. Distinct disposable SID on this same host with the matching fixture.
   Confirm both user refusals and both explicitly permitted machine recoveries.
2. A physical test token with a disposable key, pinned modules and operators
   on two OSes. Verify exchange, negative controls and hardware provenance.
3. Independent disconnected Windows and Linux operators with supported
   .NET providers, the identical kit, authenticated records and both reports.
   Review the intermittent state refusals before acceptance. Local CI
   does not satisfy hosted checks or establish independent execution.
