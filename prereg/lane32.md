# Pre-registration: Lane 32, independent qualification

Written before any Lane 32 code on `lane32/independent-qualification`, base `main` @ `96e5b25`. The questions, cell definitions, pass rules and counting rule below stay as written. Any change gets its own dated entry under "Amendments".

## Question

Do this week's Protocol-Q results (Lane 19 suites, Lane 20 native engine, the slh192 suite and the pre-shared key layer) hold up away from the one Linux container that produced them: on macOS and Windows, and against a CMS implementation that Protocol-Q did not write?

## Evidence labels

- **MEASURED**: run by `tools/qualify_lane32.py` on the named host; the signed evidence file is the record.
- **BUILT, NOT RUN**: code exists and is wired into the script, but no host here has run it.
- **DESIGN**: written down, not built.
- **REFERENCE**: a published value compared with ours.

## Matrix

One cell is one (suite, layout, sealer, opener, control) on one operating system.

| Axis | Values |
| --- | --- |
| Suite | `v1`, `cnsa2`, `slh192` |
| Layout | `v1`, `v2`, `v2-psk` (the pre-shared key layer exists only on the v2 layout) |
| Engine | Protocol-Q `openssl`, Protocol-Q `native` |
| Implementation | Protocol-Q (either engine), Bouncy Castle 1.87 (`tests/interop/CmsPeerSuites.java`) |
| Operating system | Linux, macOS, Windows |

Sealer and opener each range over `pq-openssl`, `pq-native` and `bc`. Every ordered pair is run except `bc → bc`, which tests nothing of ours. That is 8 pairs.

The native engine has no SLH-DSA. For `slh192`, any pair that includes `pq-native` has one expected cell, `refused_by_name`: the native engine refuses the suite with its own message and writes nothing. It counts as a pass only for that exact refusal.

### Controls

The opener applies each one. A refusal passes only if the opener exits with an error **and** leaves no output file.

| Control | Applies to |
| --- | --- |
| `round_trip`: exact bytes recovered | every pair |
| `changed_signature`: last byte of the wire flipped | every pair |
| `resigned_damaged_tag`: the real sender re-signs, with the suite's own digest, an inner layer whose GCM tag is damaged | every pair |
| `wrong_recipient_key`: opened with another recipient's key of the same type | every pair |
| `wrong_digest`: a real signature over the suite's inner layer made with the wrong signed-attribute digest (SHAKE256 for `cnsa2`, SHA-256 for `slh192`) | `cnsa2` and `slh192` rows, every opener |
| `below_floor`: a `v1` or `slh192` envelope opened with a `cnsa2` minimum | Protocol-Q openers |
| `wrong_psk`: opened with a different 32-byte key | `v2-psk` |
| `missing_psk`: layered envelope opened without a key | `v2-psk` |
| `psk_on_plain`: unlayered v2 envelope opened with a key | `v2-psk` |

The Bouncy Castle peer written for this lane enforces the suite table itself (algorithm identifiers, KDF, digest, no parameters), so suite controls count on Bouncy Castle openers too. Lane 19's peer, `CmsPeer.java`, stays as it was: its source digest is in recorded evidence.

### Findings rule

A cell that fails is recorded as failed and filed as a finding. Neither side's code is changed to make a cell pass in this lane. If Bouncy Castle cannot do something a suite needs (for example, SLH-DSA in CMS), the cells it cannot run are `FAIL` with the reason, not removed.

## Metric

Cells passing, per operating system and in total, over suite × layout × engine × OS × implementation as defined above. The script prints and signs the exact count; the denominator is the number of cells the matrix defines, not the number that ran. A cell the host could not run (no Java, no JARs) counts as not passing.

Baseline from recorded evidence before this lane (`evidence/suite-matrix.linux-openssl-4.1.1.json`, `tests/test_slh192_psk.py`): Bouncy Castle has opened and sealed `v1` envelopes in the `v1` and `v2` layouts only. It has never met `cnsa2` or `slh192`. No cell of any kind has run on macOS. Windows has a recorded `v1`/`v2` product exchange (`evidence/protocol-q-v2-windows.json`), but no suite matrix.

## Fixed vectors

1. `fixtures/protocol-q-slh192-v1/` and `fixtures/protocol-q-slh192-v2/`: one envelope each, with the sender certificate, the recipient certificate **and the recipient's published test private key**, so any implementation can open the vector and recover a known payload, not only check a signature.
2. `fixtures/protocol-q-psk-v2/`: a layered v2 envelope with its published test keys and the published 32-byte pre-shared key.
3. `fixtures/psk-layer-kat.json`: known answers for the key layer alone. Fixed key, salt, nonce, pins and plaintext give fixed bytes. Pass = Protocol-Q's `psk.unwrap` recovers every plaintext, and the Bouncy Castle peer, written independently from the layer format in `PROFILE-v2.md`, produces the same bytes from the same inputs.

All published keys are labelled test keys in their file names and manifests.

## RFC 9814 digest table

Check that the `slh192` pin (signed-attribute digest SHA-512, OID 2.16.840.1.101.3.4.2.3) matches the RFC 9814 digest table for `id-slh-dsa-sha2-192s`. Cite the section. Record any place where the suite is stricter or looser than the RFC. **REFERENCE**, plus one **MEASURED** check that an envelope sealed on each opener path carries that digest.

## Evidence files

`tools/qualify_lane32.py` runs the full test suite, the matrix, the fixed vectors and the RFC check, then writes `evidence/lane32.<os>-<arch>.json` and a detached signature file beside it. The signature is hybrid: Ed25519 and ML-DSA-65, both required, over a domain-separated message. The evidence file records the host, the Python, OpenSSL and Java versions, the SHA-256 of the OpenSSL executable and of each JAR, and the commit it ran at. A file signed by a key generated on the spot proves the file was not changed afterwards. It does not prove who ran it. The evidence says which of the two it is.

## Acceptance (from the lane brief)

1. Evidence files for three operating systems.
2. Bouncy Castle opens Protocol-Q envelopes, and the reverse, for each suite it supports, with refusal controls.
3. Any mismatch filed as a finding, not patched around.

Out of scope: making the native engine the default. That waits for a green matrix.

## Amendments

(none)

## Results so far (2026-12-05)

Full record: [evidence/lane32.linux-x86_64.json](../evidence/lane32.linux-x86_64.json), with its signature. Every Linux figure below is MEASURED on one Linux x86_64 cloud workspace: Python 3.13.18, `cryptography` 50.0.1, OpenSSL 4.1.1 from the pinned conda-forge package (executable SHA-256 `f0f44552…09da`, the same binary as `evidence/suite-matrix.linux-openssl-4.1.1.json`), commit `3abe385`.

| Item | Linux | macOS | Windows | Label |
| --- | --- | --- | --- | --- |
| Matrix cells passing | 174 / 357 | not run | not run | MEASURED / BUILT, NOT RUN |
| Protocol-Q openers (`pq-openssl` 96/153, `pq-native` 78/117) | every Protocol-Q↔Protocol-Q cell passes | | | MEASURED |
| Bouncy Castle cells (183) | 0, not run | | | BUILT, NOT RUN |
| Public fixed vectors, Protocol-Q openers | 9 / 9 | | | MEASURED |
| Fixed vectors and key-layer answers, Bouncy Castle | not run | | | BUILT, NOT RUN |
| RFC 9814 digest check | pass | | | REFERENCE + MEASURED |
| Full test suite | 210 passed, 6 skipped, 0 failed | | | MEASURED |

**Why the Bouncy Castle cells did not run.** This workspace's network policy refuses Maven Central and bouncycastle.org, so the three 1.87 JARs whose digests are recorded in `evidence/cms-interop.json` could not be fetched. Lane 20 hit the same wall. `tests/interop/CmsPeerSuites.java` is written and wired into the script, but it has not been compiled against 1.87. Its first compile on a host that has the JARs is part of the next run. Until then it is BUILT, NOT RUN, and every cell it owns counts as not passing.

**Same suite on a CRLF checkout.** A clone made with `core.autocrlf=true` (Git for Windows' default), on the same Linux host, gave the same full-suite result: 210 passed, 6 skipped. `.gitattributes` already pins `*.pem`, `*.json` and `*.py` to LF. This lane adds `*.bin binary` for the published pre-shared key. MEASURED (simulation, not Windows).

### RFC 9814 digest table

REFERENCE: RFC 9814 (July 2025), section 4, "Signed-Data Conventions", under `digestAlgorithm`. The table lists `id-slh-dsa-sha2-192s` with SHA-512. `id-slh-dsa-sha2-192s` is 2.16.840.1.101.3.4.3.22 (RFC 9814 §3). SHA-512 is 2.16.840.1.101.3.4.2.3 (RFC 5754 §2.4). The `slh192` entry in `protocol_q/provider.py` pins exactly that pair, and both OpenSSL-sealed layouts were measured carrying SHA-512.

Where the suite differs from the RFC:

- **Stricter.** With signed attributes present, the RFC requires a hash that produces at least twice the size of the SLH-DSA tree hash. The table lists the hash every implementation MUST support for each set. For the 192-bit sets, SHA-384 also meets the twice-the-size rule. `slh192` accepts SHA-512 only, so an envelope another implementation signs with SHA-384 is refused even though the RFC allows it.
- **Stricter.** The RFC says the digest AlgorithmIdentifier SHOULD NOT carry parameters. Protocol-Q refuses parameters outright.
- **Not applicable.** The RFC lets signers use SHA-256 when signed attributes are absent. Protocol-Q always signs attributes, and the v2 layout requires them.

The code comment in `provider.py` ("RFC 9814 §4 pairs the 192-bit SHA-2 sets with SHA-512") is accurate to the table. No mismatch.

### Findings

None yet on the Protocol-Q side of the matrix. Bouncy Castle findings, if any, will be filed after the first run that has the JARs.
