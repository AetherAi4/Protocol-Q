# Protocol-Q CLI distribution and notices

AetherAi4 distributes the Protocol-Q CLI source, release documentation, profile and generated vector in this release under the Apache License, Version 2.0. See LICENSE for the terms.

| Included material | Origin and review scope |
| --- | --- |
| Python CLI, provider, CMS profile checks, delivery functions, native CMS backend (preview), identity commands and compatibility imports | Aether's Protocol-Q implementation of the Protocol L profile. The approved scope includes the Protocol L-derived runtime. |
| Quickstart, profile, packaging metadata and entry points | Aether project documentation and packaging |
| Fixture envelope, sender certificate and digest manifest | Generated public test data. Private keys were discarded. |
| Qualification driver and Java CMS peer in the source distribution | Aether test code. The peer calls Bouncy Castle APIs. |

Python, the ASN.1 dependencies, the `cryptography` package, OpenSSL, Java and Bouncy Castle are obtained separately under their respective terms. The release archives contain no native provider binaries or provider JARs. Aether's Atlas, Predator, Nano and IBM research code are outside this source distribution.
