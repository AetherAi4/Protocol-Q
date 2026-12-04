# Lane 20 preregistration: native backend and key commands

Written before any Lane 20 code. Later sections may add results, but the questions, pass conditions and counting rule below stay as written. Any change to them gets its own dated entry under "Amendments".

## Scope as run

Lane 20 assumes Lane 19's `PROFILES` table, which is not on `main` (checked 2026-12-04: one `PRIMARY` suite, no `cnsa2`). The owner chose to start with **v1 only**. `cnsa2` is accepted by no command yet and is listed as open in the results. Lane 2's inner-header checks exist as `_check_inner` / `_check_outer` in `delivery.py` and are reused unchanged.

## Evidence labels

- **MEASURED**: run in this lane, with the command or test that produced it.
- **REFERENCE**: a published value (an RFC appendix) compared against our output.
- **NOT RUN**: required for acceptance and not executed here, with the reason.

## Questions and pass conditions

1. **Primitives.** Which `cryptography` release first ships each primitive the native backend needs: ML-KEM-768, ML-DSA-65, HKDF, AES key wrap, AES-GCM? Pin the minimum that passes the native test suite. If a needed primitive is missing, report it; do not substitute or hand-write one.
2. **Reference vector.** NativeBackend opens the RFC 9936 Appendix C AuthEnvelopedData (SHA-256 `e514ca67…21cf`, the same bytes recorded in `evidence/native-reference.json`) and refuses it with a modified tag. Pass = exact plaintext recovered and modified tag refused with no output.
3. **Differential matrix (v1).** For each direction: Native seals → OpenSSL opens, OpenSSL seals → Native opens, Native ↔ Bouncy Castle both ways. Pass = byte-exact recovery in every cell, with `_check_outer`, `_check_inner` and DER re-encode equality applied to both backends through the shared `delivery.py` path.
4. **Refusal controls on Native.** Every existing refusal control (changed signature, untrusted signer, re-signed damaged GCM tag, wrong recipient key, signed classical inner envelope, existing destination) refuses under NativeBackend with no output file.
5. **Malformed input.** A time-boxed fuzz run feeding mutated envelopes to NativeBackend open. Pass = every input either raises a controlled refusal or returns exactly the original plaintext. Any other exception, or any output from a mutated input that differs from the original plaintext, fails.
6. **Key commands.** `keygen`, `fingerprint` and `enroll` behave the same under both backends. `enroll` refuses on fingerprint mismatch and writes nothing. Key files are created 0600 and never land in the peers directory.

## Hill-climb metric: commands to a first verified exchange

**Counting rule.** One command = one line the user types at a shell prompt, taken from the quickstart text alone, from a fresh machine with Python already present, through a verified first exchange (both people, fingerprint confirmation included). Comment lines, blank lines and output are not counted. Setting an environment variable the text asks for counts as one command. Moving a file between people and reading a fingerprint aloud are not shell commands and are not counted. The tamper demonstration is not counted.

**Baseline (MEASURED from the RC4 README at tag `v0.1.0rc4`).** Alice (sender) 29 commands: 9 install, 2 provider variables, 4 provider check, 14 enrollment and seal. Bob (recipient) 23 commands: 9 install, 2 provider variables, 4 provider check, 3 key generation, 2 pin variables, 3 open.

**Floor to ship.** 5 or fewer per person. The fingerprint check may not be removed, defaulted or made optional to reach it.

## Acceptance (from the lane prompt)

RFC 9936 reference vector opens; full differential matrix green for both profiles on Linux, macOS and Windows; fuzz property holds for the time-boxed run; quickstart run from a clean VM by a script that follows only the README text; package installable from PyPI (prerelease) with matching checksum. Until all of these are met, `--backend` defaults to `openssl`, native is labelled "preview", and nothing calls it qualified.

## Amendments

None yet.
