# Reproduce the independent CMS exchange

Run from the Protocol-Q checkout on a qualification host. Install the Atlas and Predator builds listed in the build receipt, their runtime dependencies, and the pinned Protocol-Q runtime in the same Python environment. Use a trusted OpenSSL distribution and its approved executable SHA-256. The recorded build used OpenSSL 4.1.1 and Java 8 on Windows. Use a maintained Java runtime for new runs. Provision the three Bouncy Castle JDK18on 1.87 JARs from the official distribution and compare them to the receipt. The Java peer calls the Bouncy Castle CMS and JCA APIs directly. It is fixture code. [Product build receipt](../../evidence/product-builds.json) · [Provider and JAR digests](../../evidence/cms-interop.json) · [Bouncy Castle Java distributions](https://www.bouncycastle.org/download/bouncy-castle-java/)

Set `BC_DIR` to the folder containing the JARs, `PROTOCOL_Q_OPENSSL` to the absolute executable path, and `PROTOCOL_Q_OPENSSL_SHA256` to the independently approved digest. Activate the environment containing the installed product commands.

```powershell
$peer = (Resolve-Path $env:BC_DIR).Path
$jars = @('bcprov', 'bcpkix', 'bcutil') | ForEach-Object {
    (Resolve-Path (Join-Path $peer "$_-jdk18on-1.87.jar")).Path
}
$jarPath = $jars -join [IO.Path]::PathSeparator
javac -cp $jarPath -d $peer tests/interop/CmsPeer.java
if ($LASTEXITCODE -ne 0) { throw "CMS peer compilation failed" }
$classPath = (@($peer) + $jars) -join [IO.Path]::PathSeparator
python tests/interop/qualify.py --classpath $classPath `
    --openssl $env:PROTOCOL_Q_OPENSSL --sha256 $env:PROTOCOL_Q_OPENSSL_SHA256 `
    --atlas (Get-Command atlas-delivery).Source --predator (Get-Command predator).Source
```

The recorded build used the Eclipse 3.26.0 compiler with `java -jar ecj-3.26.0.jar -1.8 -cp <jarPath> -d <peer> tests/interop/CmsPeer.java`. Run Python with assertions enabled. Success emits JSON and exits zero. Each run creates ephemeral keys and policies, so envelope and signed-manifest digests change. The deterministic two-member ZIP, byte-for-byte recovery and agreement across all four result digests can be checked on every run.

| Observation | Expected result |
| --- | --- |
| Installed Ship seals a signed manifest and Java opens it | Recovered bytes equal the original manifest |
| Java seals the manifest and installed Atlas receives it | Exact bytes and an authorized MATCH |
| Installed Atlas seals and installed Ship receives | Same approved plan and result digest |
| Both peers independently seal the generated ZIP | Both recover the original ZIP bytes |
| Signature damage or an authenticated envelope containing a corrupted GCM tag | Both receivers refuse and create no output |
| Revocation, expired release or peer policy, mismatched audience, rotated peer pin, stale approval or wrong inner authority | Structured product refusal and no new output |
| Existing destination | Original contents survive the retry |

This run covers two CMS engines on one host with public fixture inputs. The consumer commands deliver the signed manifest. The archive is supplied separately for product verification. An offline restore and a live enrollment challenge each require their own receipt.

## Suite matrix (Lane 19)

`suite_matrix.py` runs the transport-level matrix {v1, cnsa2} × {OpenSSL→OpenSSL, OpenSSL→BC, BC→OpenSSL} × {round trip, changed signature, re-signed damaged GCM tag, wrong recipient key}. On Protocol-Q receivers it adds the downgrade control (v1 envelope opened with `--min-suite cnsa2`) and the mixed-suite controls. It needs no Atlas or Predator install. Compile `CmsPeer.java` as above, then run:

```sh
python tests/interop/suite_matrix.py --require-all --openssl "$PROTOCOL_Q_OPENSSL" \
    --sha256 "$PROTOCOL_Q_OPENSSL_SHA256" --classpath "$PEER_DIR:$BC_DIR/bcprov-jdk18on-1.87.jar:$BC_DIR/bcpkix-jdk18on-1.87.jar:$BC_DIR/bcutil-jdk18on-1.87.jar"
```

On Windows, join the classpath with `;`. The run exits zero only when every cell ran and passed. `CmsPeer` takes an optional seventh argument, `v1` or `cnsa2`. The product exchange in `qualify.py` stays on v1 until Atlas and Predator accept cnsa2.
