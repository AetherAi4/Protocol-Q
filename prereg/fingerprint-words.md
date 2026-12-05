# Lane 36 preregistration: fingerprints people can say

Written before any Lane 36 code. Later sections may add results, but the question, encoding, pass conditions and trial protocol below stay as written. Any change gets its own dated entry under "Amendments".

## Question

Reading a fingerprint aloud is the one step in an exchange that only people can do. Today it is 64 hex digits in 16 groups of four. Can the same SHA-256 be shown as words, or as a QR code, so that a mistake in that step is caught instead of passed, without the tool ever comparing fewer than 256 bits?

## Evidence labels

- **MEASURED**: run in this lane, with the command or test that produced it.
- **REFERENCE**: a published value compared against ours.
- **NOT RUN**: required and not executed here, with the reason.

## What stays the same

- The fingerprint is the DER SHA-256 of the signing certificate. That 32-byte value is what gets compared and what `enroll` stores in `peers/NAME.fingerprint`, as 64 hex digits, exactly as now.
- Words and QR are display and input forms only. Every form decodes to the full 32 bytes before any comparison; nothing is compared on a prefix, a subset of words or a shorter "safety number".
- Hex stays the default output of `protocol-q fingerprint`.

## Word form

- **List.** The BIP-39 English word list, unchanged: 2048 words, MIT licence, from `bitcoin/bips` `bip-0039/english.txt`. Its published SHA-256 is `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`; the vendored copy must match it, and a test checks that on every run. The list was built so that the first four letters identify each word and near-pairs like build/built are left out. No words are added, removed or reordered.
- **Data words.** The 256-bit digest followed by 8 zero bits is cut into 24 groups of 11 bits, most significant first. Each group is an index into the list. A decoder refuses any input whose 8 trailing bits are not zero.
- **Checksum word.** Word 25. Treat each index as an element of GF(2^11) with modulus x^11 + x^2 + 1 (primitive, order 2047, checked by a test). The checksum is the sum over data words of α^(i+1) · w_i for positions i = 0..23. Because every weight is a distinct non-zero element, and the checksum position effectively has weight 1, which none of the others equals:
  - any one wrong word, in any position including the checksum, changes the sum and is always caught;
  - any two different words that trade places, adjacent or not, including with the checksum word, are always caught.
  This is a guarantee from the construction, not a probability, and the tests check it exhaustively for sample digests.
- **Not a BIP-39 mnemonic.** The layout is not BIP-39's checksum rule. These words are a public fingerprint, not a seed, and must not be treated as one.
- **Input rules for words.** Case is ignored; spaces, hyphens, commas and line breaks separate words. Exactly 25 words. A word not on the list is refused by position. There is no prefix completion and no guessing the nearest word: a misheard word is refused, not corrected.

## QR form

- **Payload.** `PROTOCOL-Q:FP:SHA256:` followed by the 64 uppercase hex digits. This uses only the QR alphanumeric character set, so the code stays small. The payload is the full digest.
- **Printing.** `protocol-q fingerprint FILE --qr` prints the code in the terminal, dark modules on a forced light background so it scans in a dark-themed terminal, with the hex beneath it.
- **Library.** QR encoding uses `segno` (BSD, pure Python, no dependencies) as an optional extra, `pip install "aether-protocol-q[qr]"`. Decoding the payload needs no library, so `--expect` takes it on every install. The core dependency set does not change.

## `--expect`

`seal`, `open` and `enroll` accept any of the three forms in `--expect`. The form is chosen by shape, never by trying one and falling back: 64 hex digits after removing spaces and colons is hex; text starting with the QR prefix is the payload; anything else is read as words. Each path ends in a 32-byte value, and the code checks that length before comparing.

## Pass conditions

1. **Round trip.** For every form, decode(encode(d)) == d. Words and the QR payload are tested on random digests and on the all-zero and all-ones edge cases; the QR image is also decoded back if a decoder is installed, and recorded NOT RUN if not.
2. **Wrong word refused.** For sample digests, every single-word substitution (25 positions × 2047 other words) is refused, and `enroll` with such words writes nothing to the peers folder.
3. **Swap refused.** For sample digests, every swap of two positions holding different words (300 pairs) is refused, with the same nothing-enrolled check.
4. **Distinct digests, distinct words.** A property test over random pairs of distinct digests finds no two rendering the same words. Since decode inverts encode exactly, the mapping is one-to-one for all inputs, and the property test is a check on that, not the proof.
5. **No truncation.** Every decode path asserts the value it returns is 32 bytes, and a test asserts the same from outside. A search of the diff for slicing of the digest finds none outside display grouping.
6. **Nothing else moves.** Every existing test passes unchanged, and hex output of `fingerprint` is byte-for-byte what it was.

## Metric: read-aloud errors, hex against words

**Protocol.** Two people on a voice call, on separate machines. `tools/readaloud_trial.py` makes 20 random fingerprints per form from a shared seed, alternating hex and words. The reader sees one at a time and reads it aloud; the listener types what they hear, with no repeats unless the listener asks. Per trial the tool records: did the typed value decode to the right 32 bytes; how many groups or words were wrong; for words, whether the checksum caught it before comparison; and seconds taken.

**Primary number.** Trials per form where the listener's value was not exactly right (out of 20).

**Decision rule.** If words have fewer or equal wrong trials than hex, the quickstart suggests reading words. If words do worse, they stay available and the quickstart keeps hex. Either way both forms are always refused on any error; this test is about how often people have to try again, not about safety.

This needs two people. If it is not run in this lane, it is recorded as NOT RUN and the tool ships so the owner can run it.

## Out of scope

Shorter "safety numbers", partial comparison, or any comparison of fewer than 256 bits. Words for the `--sender-sha256` / `--recipient-sha256` pin flags. Changing what `keygen` prints.

## Amendments

(none)

## Results

Host for everything MEASURED: one Linux x86_64 container, Python 3.13, `cryptography` 50.0.1, OpenSSL 4.1.1 from the pinned conda-forge package (`tests/posix_providers.py`). Tests: [tests/test_fingerprint_words.py](../tests/test_fingerprint_words.py).

| # | Condition | Result | Label |
| --- | --- | --- | --- |
| 1 | Round trip | Words, QR payload and hex all decode to the original 32 bytes for 20,000 random digests and four edge cases, in every accepted spelling (spaces, `/` groups, hyphens, commas, upper case). The printed terminal QR, rebuilt into pixels from the characters themselves, scans with ZXing (`zxing-cpp` 3.2.1) to the exact payload for 202 of 202 digests. Not yet scanned with a phone camera off a real screen. | MEASURED, NOT RUN (phone) |
| 2 | Wrong word refused | Every single-word substitution, 25 × 2047 = 51,175 per digest, refused by the words decoder for five sample digests: 0 passed. Through `enroll`, three substitutions at each of the 25 positions and every swap were refused with "Nothing was enrolled", and the peers folder stayed empty. | MEASURED |
| 3 | Swap refused | Every swap of two positions holding different words refused for five sample digests (300 pairs each for the random samples). Control: with every checksum weight set to 1 the swap and CLI tests fail (7 failures), so the tests do detect a checksum that misses swaps. | MEASURED |
| 4 | Distinct digests, distinct words | 20,000 random pairs, no collision. The mapping is one-to-one because decode inverts encode exactly. | MEASURED |
| 5 | No truncation | `from_words`, `from_qr_payload` and `parse` each check for exactly 32 bytes; `normalize_fingerprint` checks again before returning hex; a test asserts the stored peer value is 32 bytes for every form. The digest is never sliced. The only slicing in the change is display grouping, the QR prefix, and the 24 data words ahead of the checksum. | MEASURED |
| 6 | Nothing else moves | Full suite with the pinned OpenSSL: 233 passed, 6 skipped (the Bouncy Castle cells: this host can't reach Maven Central). Default `fingerprint` output has the same four fields and hex as before. | MEASURED, NOT RUN (BC) |

**Metric: read-aloud errors, hex against words. NOT RUN.** This needs two people. `tools/readaloud_trial.py` is ready, and a scripted session in the tests checks that it scores correctly. Until it runs, the quickstart keeps hex as the main path and only mentions words.

**Choices made along the way**

- *QR is an optional extra.* `segno` installs only with `[qr]`, so the core dependency set is unchanged. A plain install still accepts the QR payload in `--expect`; only drawing the code needs the extra. `segno` and `zxing-cpp` were added to the `test` extra.
- *`--qr` output.* The code goes to stdout first, then the usual JSON line, which also carries `qr_payload`. The rest of the CLI prints JSON only, so scripts should read the last line.
- *Keygen is unchanged.* It still prints hex only. The quickstart points to `fingerprint --words`.
