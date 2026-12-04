# Protocol-Q CLI release candidate

Private owner-review artifact. Apache-2.0 is proposed for the implementation and accompanying Aether materials. Public redistribution awaits the rights holder's approval for these specific files.

| Included material | Origin and review scope |
| --- | --- |
| Python CLI, provider, CMS profile checks, delivery functions and compatibility imports | Aether's Protocol-Q implementation of the Protocol L profile. Confirm upstream Protocol L redistribution rights for the implementation. |
| Quickstart, profile, packaging metadata and entry points | Aether project documentation and packaging |
| Fixture envelope, sender certificate and digest manifest | Generated public test data. Private keys were discarded. |
| Qualification driver and Java CMS peer in the source distribution | Aether test code. The peer calls Bouncy Castle APIs. |

Python, the ASN.1 dependencies, OpenSSL, Java and Bouncy Castle are obtained separately under their respective terms. The release archives contain no native provider binaries or provider JARs. Aether's Atlas, Predator, Nano and IBM research code are outside this source distribution.
