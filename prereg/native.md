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

**2026-12-04, question 5 tightened.** The lane prompt says a mutated input must never produce output. The fuzz test now fails on any output from a changed input, even when that output equals the original plaintext. Inputs a mutation left unchanged may still open. This is stricter than the condition written above, never looser.

## Results

Full record: [evidence/native-lane20.json](evidence/native-lane20.json). Host for everything MEASURED: one Linux x86_64 container, Python 3.13, OpenSSL 4.1.1 from the pinned conda-forge package.

| # | Question | Result | Label |
| --- | --- | --- | --- |
| 1 | Primitives | `cryptography` 47.0.0 added ML-KEM-768/1024 and ML-DSA. 47 cannot read an ML-KEM certificate; 48–49 interoperate but cannot issue one. 50.0.0 is the first release where the whole native suite passes, so the pin is `>=50.0.0,<52`. **ML-KEM-512 is in no release up to 51.0.1.** | MEASURED |
| 2 | Reference vector | **Partial.** The vector is ML-KEM-512, which `cryptography` lacks. Every native layer after the KEM matches the RFC: KDF input, KEK, unwrapped CEK, and `Hello, world!` recovered from the published shared secret, with the modified tag refused. The pinned OpenSSL decapsulates the vector to that same published secret. | REFERENCE, MEASURED |
| 3 | Differential matrix (v1) | 27 of 27 cells recovered exact bytes: Native→OpenSSL, OpenSSL→Native and Native→Native, over three payloads and three kinds of identity, including OpenSSL's seed-plus-expanded keys. Bouncy Castle cells are wired into CI but **not run**: this host can't reach Maven Central. | MEASURED, NOT RUN |
| 4 | Refusal controls | All refused with no output, on envelopes made by either backend. | MEASURED |
| 5 | Malformed input | 20,000 examples per property, three properties: 0 unhandled exceptions, 0 outputs from changed input. An exhaustive single-bit-flip scan (39,408 flips) found 0 openings after the fix below. | MEASURED |
| 6 | Key commands | Mismatch writes nothing, keys are 0600, the peers folder holds no keys, and a peer file swapped after enrollment is refused. The Windows ACL path has not been run. | MEASURED, NOT RUN |

**Command count.** Baseline 29 (Alice) and 23 (Bob). Now **5 and 5**, fingerprint check still mandatory. `tools/quickstart_replay.py` ran only the README's marked blocks from a locally built wheel and recovered exact bytes. That is a rehearsal: not a clean VM, not PyPI.

**Findings along the way**

- *Fixed, shared path.* pyasn1 raised `OverflowError` for an oversized DER length inside `delivery.py`'s strict DER check, so a crafted envelope crashed both backends with an unhandled exception instead of a refusal. It is now a `ProfileMismatch`.
- *Fixed, native only.* `SignedData.version` and `SignerInfo.version` sit outside the signature. Changing either one still let the envelope open. NativeBackend now enforces the RFC 5652 version rules.
- *Open, OpenSSL path.* The qualified OpenSSL path still opens envelopes with those version fields changed. The plaintext is still authentic, but the framing can be altered. Tightening `_check_outer` would change the qualified path, so that decision is left to the owner.

**Acceptance status: not met.** Native stays "preview" and `--backend` still defaults to `openssl`. Still open: the reference vector's KEM step in native code (needs ML-KEM-512 in `cryptography`), the Bouncy Castle cells, macOS and Windows, cnsa2, a clean-VM quickstart, and the PyPI prerelease.
