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
