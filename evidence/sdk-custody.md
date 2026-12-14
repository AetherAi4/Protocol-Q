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
