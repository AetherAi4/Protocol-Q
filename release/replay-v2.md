# Replay the Protocol-Q v2 candidate

Use a fresh Unix x86-64 qualification host with Python 3.12+, pip, a maintained JDK with `java` and `javac`, and a hard-link capable filesystem. Provision the RC4-qualified OpenSSL 4.1.1 package and extracted libraries using the [provider manifest](v2-openssl-linux-x64.json). For the unsupported-provider control, the RC4 Ubuntu executable was OpenSSL 3.0.13 with SHA-256 `5b85653f2ecdbec051d060903dc86557311f6ebe3f4c33afe57fbeef02f97bce`. [RC4 toolchain evidence](../evidence/rc4-platforms.json)

Pre-stage the five Python wheels named in `WHEELHOUSE` in [the replay driver](../tools/replay_v2_cli.py) and the Bouncy Castle 1.87 `bcprov`, `bcpkix` and `bcutil` JDK18on JARs in one input directory. The replay verifies their expected SHA-256 digests before building or compiling. Use verified upstream packages. Export `PQ_INPUTS`, `PQ_PROVIDER_ROOT`, `PQ_OLDER_OPENSSL` and `PQ_OLDER_SHA256` as the absolute paths and approved digest for these inputs.

```sh
python3 tools/replay_v2_cli.py HEAD \
  --inputs "$PQ_INPUTS" --provider-root "$PQ_PROVIDER_ROOT" \
  --provider-manifest release/v2-openssl-linux-x64.json \
  --older-openssl "$PQ_OLDER_OPENSSL" --older-sha256 "$PQ_OLDER_SHA256" \
  --artifacts v2-build --output v2-receipt.json
```

This command exports the reviewed standalone source inventory, builds a candidate wheel and sdist, installs both separately offline, and invokes the installed commands from temporary fixture directories. It compiles the three Java fixture sources shipped in the sdist. The receipt includes archive contents, hashes, exact toolchain versions, both native install pairings, output byte counts, recovered content hashes, refusal gates, and byte overhead measurements. The keys and envelopes are freshly generated. Run the command from the implementation revision to reproduce the [acceptance matrix](acceptance-v2.md).

## Windows replay

Use the [Windows x64 provider manifest](v2-openssl-windows-x64.json). The Windows run used Python 3.13.5, Java 8u211 and the Eclipse 3.26.0 compiler, with the Bouncy Castle and OpenSSL binaries verified against their hashes. On a Windows runner with a modern JDK, omit the Eclipse option. The driver checks the Eclipse JAR when it is supplied.

```powershell
python tools/replay_v2_cli.py HEAD --inputs $env:PQ_INPUTS `
  --provider-root $env:PQ_PROVIDER_ROOT --provider-manifest release/v2-openssl-windows-x64.json `
  --older-openssl $env:PQ_OLDER_OPENSSL --older-sha256 $env:PQ_OLDER_SHA256 `
  --ecj $env:PQ_ECJ --artifacts v2-build --output v2-receipt.json
```
