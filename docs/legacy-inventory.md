# Classical key and certificate migration inventory

Use the opt-in SARIF report to locate classical public keys and certificate
signatures in a local file tree. Start with a disposable copy of the repository
and choose a fresh output path.

```sh
python -m protocol_q inventory fixtures/inventory --legacy-sarif --output migration.sarif
python -m protocol_q inventory fixtures/inventory --legacy-sarif --fail-on legacy
```

The second command writes the report to stdout and returns 1 on this corpus.
Omit the gate to return 0 after any completed scan. A gate match is a
completed report. Missing paths, I/O errors, an existing destination or
incompatible options return 2. The file writer stages the completed report
and uses a hard link without replacement. It requires a filesystem that
supports hard links. No report is published on a failed scan.

## Read the results

[designed] The migration list answers a different question from CNSA list
membership. RSA-3072 is a classical key even when listed in the interim suite.
ML-DSA-65 is outside the listed parameter sets and is excluded from the
classical key count. The regular table, JSON, SARIF, GitHub Action and
`--fail-on outside` retain their original behavior. Legacy mode uses the
packaged CNSA rules for context and accepts only the optional legacy gate.

| Rule | Meaning |
| --- | --- |
| PQLEGACY-KEY | A parsed RSA, DSA, DH, EC, Ed25519, Ed448, X25519 or X448 public key, including the public half of a private key |
| PQLEGACY-SIGNATURE | An RSA PKCS#1 v1.5, RSA-PSS, DSA, ECDSA, Ed25519 or Ed448 certificate signature |
| PQLEGACY-NOT-INSPECTED | An inspection gap, including encrypted or unsupported records, unparseable candidates and files over 10 MiB |

All results are notes. Only the first two rules trigger the legacy gate. A
zero exit code can coexist with inspection gaps. Review those separately.
Certificate key and signature results are independent. A classical issuer
can sign a post-quantum leaf. The signature algorithm is visible even without
its issuer. `issuerMatchVerified` indicates a direct signature match against
a scanned certificate and makes no chain trust or validity assertion.

Each result carries a relative URI and a one-based line (first line for binary
objects). A bundle has separate results per object. Use `subjectPublicKeySha256`
to group repeated appearances of the same subject public key. For certificate
signatures this still identifies the subject, never the issuer. The summary's
`distinctClassicalKeys` counts unique classical subject keys. Partial fingerprints
distinguish repeated occurrences and survive unrelated bundle reorderings at
the same relative path. Paths remain visible, so review reports before sharing.

## Scope

[designed] The report reuses the [file inventory parser](../prereg/inventory.md).
It also reads OpenSSH public entries in authorized_keys, authorized_keys2,
known_hosts and known_hosts2, including quoted authorized-key options and
host markers. It discards host, option and comment text. An entry's presence
does not imply authorization or active use. Protocol-Q v1 password, PKCS#11 and DPAPI
header markers produce an inspection gap without attempting to unlock the
record or asserting that its contents are valid.

Use a stable local directory. Symbolic links, nonregular files and the standard
inventory skip directories are outside the scan. Root symlinks are refused.
This is a candidate file scan. It cannot establish completeness, examine
runtime configuration or identify cryptographic API calls in source code.
The report makes no network requests. Hosted SARIF display is unverified.

[measured] See the [local receipt](../evidence/legacy-inventory.json) and
[tests](../tests/test_legacy_inventory.py). To repeat the schema checks, set
`PROTOCOL_Q_SARIF_SCHEMA` to a local copy of the SARIF 2.1.0 JSON schema and
install jsonschema in the test environment. Then run
`python -m pytest -q tests/test_inventory.py tests/test_legacy_inventory.py`.
