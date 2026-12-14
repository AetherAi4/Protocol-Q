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
two-key bundle. SDK operations still require individual key paths.

CurrentUser is the default. A copied DPAPI file alone cannot guarantee recovery after
loss of a Windows profile or machine. Keep a separately secured recovery source in
accordance with owner policy. The API never deletes or exports plaintext files.

Use `scope=custody.Scope.LOCAL_MACHINE` on **both** migration and recovery only when
machine-wide access is approved. Any account on that machine with access to the
record could decrypt it. File ACLs matter. A scope change requires a new migration
and pin. See Microsoft's [CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
and [CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata)
documentation.
