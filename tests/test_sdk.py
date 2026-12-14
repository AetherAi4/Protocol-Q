from pathlib import Path
from types import ModuleType
import sys

import pytest

from protocol_q.sdk import Channel, DeliveryRefused, Peer


def test_pinned_channel(tmp_path, monkeypatch):
    sender = Peer(Path("sender.pem"), "A" * 64)
    recipient = Peer(Path("recipient.pem"), "b" * 64)
    with pytest.raises(ValueError):
        Peer(Path("bad"), "")
    with pytest.raises(ValueError):
        Channel(sender, recipient, "auto")
    channel = Channel(sender, recipient, "v2")
    calls = []
    delivery = ModuleType("protocol_q.delivery")

    def record(*args, **kwargs):
        calls.append((args, kwargs))
        if args[1] == "open":
            raise ValueError("refused")
        return "v1"

    delivery.deliver_file = record
    monkeypatch.setitem(sys.modules, delivery.__name__, delivery)
    source, output, key = (tmp_path / name for name in ("in", "out", "key"))
    assert channel.seal_file("provider", source, output, key) == "v1"
    args, options = calls[0]
    assert args == ("provider", "seal", source, output, recipient.certificate,
                    sender.certificate, key)
    assert options == dict(profile="v2", sender_sha256="a" * 64,
                           recipient_sha256="b" * 64, suite="v1", psk=None)
    with pytest.raises(DeliveryRefused):
        channel.open_file("provider", source, output, key, min_suite="v1")
    assert calls[1][1]["min_suite"] == "v1"
    assert len(calls) == 2
    assert not output.exists()
