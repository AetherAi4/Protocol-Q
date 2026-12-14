# Preregistration: `protocol-q inventory`

Written before any inventory code. Changes after the first code commit are
listed under "Amendments" with the reason, never edited in place.

## Question

Given a directory, which keys and certificates can be parsed, what algorithm and
size does each use, and which NSA list (if any) names that algorithm?

The tool answers only that. It does not say whether a system is protected,
because a file scan cannot see protocols, configuration, hardware modules or
cloud key services.

## Evidence labels

Every claim in this lane's PR, README text and receipts carries one label.

- **[sourced]** taken from a primary NSA document, with document number and page.
- **[measured]** produced by running code in this branch; the command and output are committed.
- **[designed]** a choice made here, with the reason written next to it.
- **[open]** not done, with the reason.

## Primary sources

The rules come from NSA's own PDFs, fetched from media.defense.gov on
2026-12-04. Vendor summaries are not used.

1. Cybersecurity Advisory, "Announcing the Commercial National Security
   Algorithm Suite 2.0", PP-22-1338, SEP 2022 Ver. 1.0, 10 pages.
   Tables I-V (pages 3, 3, 4, 9, 10).
2. Cybersecurity Information Sheet, "The Commercial National Security Algorithm
   Suite 2.0 and Quantum Computing FAQ", U/OO/6072712-26, PP-26-3194, October
   2026 Ver. 2.2. Used only where the advisory says "TBD": the advisory names
   CRYSTALS-Kyber and CRYSTALS-Dilithium at "Level V" with specification TBD,
   and the FAQ table (page 7) names the standardized forms ML-KEM-1024
   (FIPS 203) and ML-DSA-87 (FIPS 204). Page 11 states that only ML-KEM and
   ML-DSA are in CNSA 2.0.

URL, byte length, SHA-256 and Last-Modified of each PDF are recorded in
`rules/cnsa.json`. If either document cannot be obtained, the lane stops.

## Classification rules [designed]

Three buckets, named exactly: `in CNSA 2.0`, `in CNSA 1.0 interim list`,
`outside the NSA suites`. "Interim" follows the advisory, page 4, which says
CNSA 1.0 remains required in the interim.

1. A public key is placed in a suite when its algorithm and parameter appear in
   that suite's table: RSA and DH by minimum modulus, EC by named curve, ML-KEM
   and ML-DSA by parameter set.
2. A certificate's public key and its signature algorithm are classified
   separately.
3. A signature algorithm is a composite (signature scheme + hash + signer key
   size or curve). It is placed in a suite only when every component is listed
   in that same suite. So RSA-3072 with SHA-512 is outside both: SHA-512 is
   only in the CNSA 2.0 table and RSA is only in the CNSA 1.0 table.
4. The signer's key size or curve is not in the signature algorithm identifier.
   The tool looks for the issuing certificate in the same scan and confirms it
   by verifying the signature. If the issuer is not found and the answer depends
   on it, the signature is reported as not determined, with that reason. It is
   not guessed.
5. SHA-3 appears in the FAQ only for internal hardware functions (page 8), so it
   does not place a certificate signature in any suite.
6. LMS and XMSS are in the rules for traceability. The `cryptography` package
   cannot parse their key files, so no fixture claims to detect them.

## Scope of parsing [designed]

`cryptography` package only. X.509 (PEM, DER), PKCS#8 and traditional private
keys, SPKI and PKCS#1 public keys, OpenSSH public and private keys, PKCS#12 and
Java PKCS#12 keystores without a password, CMS/PKCS#7 certificate bundles.

- Encrypted keys and password-protected PKCS#12 are listed as
  `encrypted, not inspected`.
- Legacy JKS/JCEKS files are listed as not inspected: the `cryptography`
  package cannot read that format, and the lane forbids other parsers.
- Files that look like key material but do not parse are counted as
  unparseable. Nothing is inferred from them.

## Output restrictions [designed]

Only algorithm, parameters, SHA-256 of the DER SubjectPublicKeyInfo, validity
dates and file path. No subject, issuer, serial or private material. No network
access. The tool writes only to `--output` when given, otherwise stdout.

Never in output: "vulnerable", "broken", "safe", "compliant", "quantum-proof".

## Metric and floor

Metric: correct classifications on `fixtures/inventory/`, against
`fixtures/inventory/expected.json`. The ground truth is written by hand from the
rules above and committed before the fixtures and the classifier.

Floor to ship: every supported input type is present in the corpus, with 100%
correct classifications and zero misclassifications.

## Acceptance

1. Corpus 100% [measured].
2. Test that no private key bytes reach any report format [measured].
3. Test that greps the output templates and rendered reports for the banned
   words [measured].
4. SARIF validates against the SARIF 2.1.0 schema [measured]. Rendering in
   GitHub code scanning on a test repo needs hosted Actions, which the account
   billing lock currently prevents (see Lane 21). Until that is lifted it is
   **[open]**.
5. Every rules entry carries a document and page reference.

## Amendments

Added after the first code commit. The ground truth in `expected.json` was not edited.

1. **Order inside CMS bundles.** The ground truth listed the two CMS bundles'
   certificates in the order they were added. CMS stores certificates as a DER
   `SET OF`, which serializers sort, so the file order differs. The corpus check
   now compares each file's records as a multiset. Every classification was
   already correct; only the assumed order was wrong.
2. **What counts as a candidate file.** The first dogfood run on this repo
   counted Python files that quote `-----BEGIN` as unparseable. A file without a
   key-file extension now counts only if it starts with a PEM, OpenSSH or JKS
   marker. Key material quoted inside source code or prose is out of scope.
3. **Wording test and file paths.** The corpus has a `broken/` folder for its
   unparseable fixtures. File paths come from the scanned tree, not from the
   tool, so the wording test removes them before it searches the rendered reports.
   The test still searches `inventory.py` in full.
4. **Minimum `cryptography` version [measured].** 47.0.0 has the ML-KEM and
   ML-DSA classes but cannot load them from certificates or PKCS#8, so those
   fixtures came out unparseable. 48.0.0 passes the corpus. The extra requires
   `cryptography>=48` and the command refuses to run on anything older rather
   than undercounting.
5. **OpenSSL `TRUSTED CERTIFICATE` blocks** are counted as unparseable: the
   `cryptography` package does not read that auxiliary form.
6. **Opt-in Q06 migration report [designed].** The original CNSA floor and
   ground truth remain in place. For migration planning, report classical
   public keys and certificate signatures separately, regardless of suite
   membership. Report inspection gaps without counting them as classical
   matches. Add line locations for bundles and OpenSSH records, read public
   entries in OpenSSH key lists and recognize protected record headers without
   recovery. Bound the read and refuse I/O failures so an incomplete traversal
   cannot silently produce a migration report. The additional tests were
   written during development. They are not a new blind evaluation.
