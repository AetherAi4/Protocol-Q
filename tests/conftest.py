import os
from pathlib import Path

import pytest

from protocol_q.comparison import Provider


@pytest.fixture(scope="session")
def provider():
    path = os.environ.get("PROTOCOL_Q_OPENSSL")
    expected = os.environ.get("PROTOCOL_Q_OPENSSL_SHA256")
    if not path and not expected:
        pytest.skip("Set PROTOCOL_Q_OPENSSL and PROTOCOL_Q_OPENSSL_SHA256 for native CMS")
    assert path and expected, "Supply both the provider path and its approved SHA-256"
    return Provider(Path(path), expected)
