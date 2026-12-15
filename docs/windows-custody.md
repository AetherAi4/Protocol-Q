# Windows custody preview

Use a trusted, owner-controlled directory for inputs, outputs and backups. The existing
CLI and keygen defaults are unchanged. This Python API requires Windows DPAPI and has no
plaintext fallback. It accepts the existing two-key native v1 and cnsa2 identity format
and exact 32–1024 byte PSK files. Treat slh192 custody as unsupported.

## Migration

First confirm the public bundle independently and protect the original secret files.
Use new destination paths. The following example uses disposable fixture names.

```python
from pathlib import Path
from protocol_q import custody

public = Path("fixture.pem")
private = Path("fixture.key")
record = Path("fixture.dpapi")
identity_pin = custody.migrate_identity(private, public, record)
psk_pin = custody.migrate_psk(Path("fixture.psk"), Path("fixture-psk.dpapi"))
```

Save each returned SHA-256 pin in separate trusted configuration. These pins identify
the protected files. They do not replace the peer certificate pins. Each migration
checks DPAPI readback before publishing, refuses overwrite, and leaves the source
unchanged. If interrupted before saving the pin, keep the source and repeat to a new
path. Never derive a replacement trust pin from an untrusted copy.

## Recovery drill

Back up both protected files and the public bundle. From the original Windows user
profile, recover a backup copy using its saved pin and the matching bundle.

```python
keys = custody.recover_identity(Path("backup/fixture.dpapi"), identity_pin, public)
secret = custody.recover_psk(Path("backup/fixture-psk.dpapi"), psk_pin)
```

Before retiring any source, compare recovered bytes with the originals in a trusted
process and verify a disposable exchange. Recovery returns secret bytes in memory.
Avoid printing or logging them. Python cannot guarantee erasure of all copies.
The recovered PSK works with the SDK's psk parameter. Identity recovery returns the
two-key bundle. Use the references below for routine native SDK delivery.

CurrentUser is the default. A copied DPAPI file alone cannot guarantee recovery after
loss of a Windows profile or machine. Keep a separately secured recovery source in
accordance with owner policy. The API never deletes or exports plaintext files.

Use `scope=custody.Scope.LOCAL_MACHINE` on **both** migration and recovery only when
machine-wide access is approved. Any account on that machine with access to the
record could decrypt it. File ACLs matter. A scope change requires a new migration
and pin. See Microsoft's [CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
and [CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata)
documentation.


## Delivery from a protected record

Pass a record reference in place of the operation key path. For example, on the
sender's machine, use the [pinned channel](sdk.md) with the signing certificate
from the migrated public bundle. The other peer still needs its own confirmed pin.

```python
from protocol_q.native import NativeBackend

sender = custody.ProtectedIdentity(record, identity_pin, public)
shared = custody.ProtectedPSK(Path("fixture-psk.dpapi"), psk_pin)
wire = channel.seal_bytes(NativeBackend(), b"fixture", sender, psk=shared)
```

On the recipient's machine, construct the recipient reference using its own record,
pin and bundle. Its PSK record protects the same shared bytes under the recipient's
Windows profile. Each protected file has its own pin.

```python
recipient = custody.ProtectedIdentity(local_record, local_pin, local_bundle)
shared = custody.ProtectedPSK(local_psk_record, local_psk_pin)
payload = channel.open_bytes(NativeBackend(), wire, recipient, psk=shared)
```

The file methods accept the same references. Omit psk for an unlayered envelope.
Only v2 supports the PSK layer. Each protected identity operation checks the
record digest, both keys and the exact pinned leaf for that role. The native backend
parses the selected PKCS#8 block in memory without writing a split key. Opening
checks the CMS signature and suite before retrieving the recipient identity. No
unwrapped keys are cached on the references. This is software custody, and the
process has access to plaintext key material during use. Protected identities
require NativeBackend and do not support slh192 or the OpenSSL command line.

## Two-account Windows rehearsal

Use two disposable accounts on the same Windows test host. Run from the checkout
root with the package dependencies installed. The explicit flag permits machine
protection only for newly generated test data. No account changes are made.

Under the first account, create a new fixture. Save the printed SHA-256 separately.

```powershell
python -m tools.check_windows_custody prepare test.json --allow-machine-fixtures
```

Set `$pin` to that SHA-256 in each session. From the first account, replay the
file in a new process. Both identities and both PSKs must recover.

```powershell
python -m tools.check_windows_custody owner test.json --sha256 $pin --allow-machine-fixtures
```

Give the second account a readable copy of only test.json. In that account, run

```powershell
python -m tools.check_windows_custody other test.json --sha256 $pin --allow-machine-fixtures
```

The second account must recover the two machine fixtures. Both CurrentUser
operations must return dpapi-refused. The program checks different Windows SIDs
and reconstructs the encrypted records in a private temporary directory so an
unreadable source cannot count as DPAPI isolation. Preserve the three JSON results
with their common digest, revision and Windows build. Delete the disposable fixture
copies after the drill. These diagnostics are unsigned and do not qualify a release.
