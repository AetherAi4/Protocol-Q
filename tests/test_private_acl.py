"""Windows private-file policy must follow the actual process account."""
import os
from types import SimpleNamespace

import pytest

from protocol_q import identity


def test_unparseable_sid_refuses_before_grant(tmp_path, monkeypatch):
    monkeypatch.setattr(identity, "_windows_system_directory", lambda: tmp_path)
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(stdout=b'"fixture","bad"\r\n')

    monkeypatch.setattr(identity.subprocess, "run", run)
    with pytest.raises(identity.IdentityError):
        identity._windows_private_acl(tmp_path / "empty")
    assert len(calls) == 1


@pytest.mark.skipif(os.name != "nt", reason="requires Windows ACLs")
@pytest.mark.parametrize("name", [None, "nonexistent-protocol-q-fixture"])
def test_process_account_owns_private_output(tmp_path, monkeypatch, name):
    if name is None:
        monkeypatch.delenv("USERNAME", raising=False)
        monkeypatch.delenv("SystemRoot", raising=False)
    else:
        monkeypatch.setenv("USERNAME", name)
    path = tmp_path / "private fixture"
    identity.write_private(path, b"fixture")
    assert path.read_bytes() == b"fixture"
    with pytest.raises(FileExistsError):
        identity.write_private(path, b"changed")
    assert path.read_bytes() == b"fixture"


@pytest.mark.skipif(os.name != "nt", reason="requires Windows ACLs")
def test_acl_failure_precedes_secret_write(tmp_path, monkeypatch):
    path = tmp_path / "private"

    def refuse(output):
        assert output.stat().st_size == 0
        raise PermissionError("fixture")

    monkeypatch.setattr(identity, "_windows_private_acl", refuse)
    with pytest.raises(PermissionError):
        identity.write_private(path, b"fixture")
    assert not path.exists()
