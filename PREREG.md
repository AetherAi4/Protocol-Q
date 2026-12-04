# Pre-registration: Lane 19, named suites (v1, cnsa2)

Written before any implementation code on `feat/profiles-cnsa2`.

## Question

Can Protocol-Q offer a second algorithm suite built from the CNSA 2.0 parameter sets without opening a path for a receiver to be downgraded to the weaker suite or to accept a mixture of the two?

## Suites under test

| Suite | KEM | Signature | Signed-attribute digest | KDF | Key wrap | Content |
| --- | --- | --- | --- | --- | --- | --- |
| v1 (unchanged) | ML-KEM-768 | ML-DSA-65 | not checked (unchanged from v1) | HKDF-SHA-256 | AES-256 wrap | AES-256-GCM, 12-byte nonce, 16-byte tag |
| cnsa2 | ML-KEM-1024 | ML-DSA-87 | SHA-512, exactly | HKDF-SHA-384 | AES-256 wrap | AES-256-GCM, 12-byte nonce, 16-byte tag |

Ordering: cnsa2 > v1.

## Scope change from the lane brief (owner decision, 2026-12-04)

- Lane 2's sealed `profile` field does not exist on main or on PR #1. The suite is therefore identified from the signed structure itself. The outer ML-DSA signature covers every inner algorithm identifier, so an attacker cannot change them without the sender's key. A receiver-side minimum (`--min-suite`) stops a sender-produced or replayed v1 envelope from being accepted where cnsa2 is required. The sealed-name consistency check is deferred to the Lane 2 follow-up.
- PR #1 already uses `--profile v1|v2` for delivery framing. This lane uses `--suite` and `--min-suite` for algorithms.
- Development runs use a locally built OpenSSL 4.0.4. The ship floor is met only when the owner reruns the matrix on the qualified OpenSSL host with the Bouncy Castle 1.87 JARs from the receipt.

## Matrix

{suite: v1, cnsa2} × {OpenSSL→OpenSSL, OpenSSL→BC, BC→OpenSSL} × {controls below}.

The receiver applies each control. When BC is the receiver it is a cryptographic peer, not a policy enforcer, so suite-policy controls are counted only on Protocol-Q receivers.

| Control | Receivers it applies to |
| --- | --- |
| Round trip, exact bytes | all |
| Changed outer signature | all |
| Re-signed envelope with a damaged GCM tag | all |
| Wrong recipient key | all |
| Downgrade: v1 envelope opened with `--min-suite cnsa2` | Protocol-Q |
| Mixed: ML-KEM-1024 inner signed with ML-DSA-65 | Protocol-Q |
| Mixed: ML-KEM-768 inner signed with ML-DSA-87 | Protocol-Q |
| Mixed: cnsa2 KEM and signature with HKDF-SHA-256 | Protocol-Q |
| Mixed: v1 KEM and signature with HKDF-SHA-384 | Protocol-Q |
| cnsa2 signed with a SHAKE256 attribute digest (OpenSSL's ML-DSA default) | Protocol-Q |
| Seal with a key whose type does not match the chosen suite | Protocol-Q sender |

Every refusal must leave no output file.

## Floor to ship

Every applicable cell green for both suites on the qualified host. The v1 fixture and every pre-existing test pass unchanged.

## Climb rule

A new refusal control counts only after it has been shown to pass through a deliberately loosened checker (the suite table entry relaxed for that one field). A control that a loosened checker still refuses is testing something else and does not count.

## Sources fixed before coding

- ML-KEM OIDs: RFC 9936 §3. ML-KEM-1024 requires HKDF-SHA-256 support and AES-256 wrap (§2.1). Other KDFs MAY be used (§2.1). HKDF-SHA-384 is that permitted choice, so interop with peers that implement only the MUST set is a known risk.
- ML-DSA OIDs: RFC 9882 §2. Allowed signed-attribute digests for ML-DSA-87 are SHA-512, SHA3-512 and SHAKE256 (§3.3, Table 1). CNSA 2.0 allows SHA-384 or SHA-512 only, so cnsa2 requires SHA-512.
- KEMRecipientInfo: RFC 9629 §3. HKDF OIDs: RFC 8619 §2. AES-256 wrap: RFC 3565 §2.3.2. AES-256-GCM: RFC 5084 §3.2. SHA-512: RFC 5754 §2.4.
- CNSA 2.0 parameters: NSA, *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ*, U/OO/194427-22, PP-24-4014, December 2024, Ver. 2.1, p. 3. The original 2022 advisory URL (PP-22-1338) now returns 404. The FAQ is the NSA document the current IETF CNSA 2.0 profile drafts cite.
