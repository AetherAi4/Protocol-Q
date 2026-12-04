# Protocol-Q v2 acceptance matrix

Use synthetic identities, separate wheel and source install environments outside the checkout, and the independent Bouncy Castle peer. Record artifact hashes, provider distribution and hashes, toolchain versions, JAR hashes, direction, result and output bytes.

| Case | Required result |
| --- | --- |
| Python seals and Java opens, then Java seals and Python opens | Both recover exact bytes and match both configured pins. Record file and envelope digests. |
| Protected sender and recipient mismatches, each in both directions | The fixture passes signature and GCM authentication with the configured certificates. The reader reaches the named protected identity check and refuses with zero output. |
| Missing, malformed, duplicate and reordered fields, bad magic/version, length mismatch and trailing bytes | Refuse signed and authenticated test frames before publishing plaintext. |
| Wrong trusted sender, wrong recipient key, wrong sender pin, wrong recipient pin, missing or malformed pin, multiple supplied leaves | Refuse with zero output. |
| Changed outer signature and correctly re-signed envelope with a damaged GCM tag | Refuse with zero output. |
| Unsupported native provider | Refuse with zero output. |
| Existing destination | Refuse and preserve the exact existing bytes. |
| V1 read as v2, and v2 read as v1 | Refuse both without fallback. |
| Empty, short binary, 1 MiB, file ceiling and ceiling plus one | Exact recovery through the ceiling. Reject ceiling plus one, including a valid encrypted frame with an oversized file. |
| Envelope at 16 MiB and at 16 MiB plus one | The exact ceiling reaches CMS validation. Above it is refused at the input gate. A conforming artifact near the ceiling opens. Oversized output is refused at seal. |
| Overhead for short and 1 MiB payloads | Record file and envelope sizes and v1/v2 byte difference with the same peer identities. |
