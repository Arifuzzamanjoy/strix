"""How the fence tells the gateway where a target is."""

from __future__ import annotations

import socket
from datetime import UTC, datetime
from typing import Any

import pytest

from harness import fence, gateway
from harness.scope import Scope, Window


def config(monkeypatch: pytest.MonkeyPatch, address: str, **scope: Any) -> dict[str, Any]:
    monkeypatch.setattr(fence, "connect_docker", lambda: None)
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda _host, port, *_a, **_k: [(2, 1, 6, "", (address, port))]
    )
    now = datetime.now(UTC)
    window = Window(now.time(), now.time())
    rules = Scope("t", ["shop.example"], window, now.date(), **scope)
    target = rules.check_target("http://shop.example")
    return fence.Fence("0" * 8, rules, [target], now)._config(None)


def test_public_target_is_looked_up_outside_the_fence(monkeypatch: pytest.MonkeyPatch) -> None:
    assert config(monkeypatch, "93.184.215.14")["targets"][0]["address"] == "93.184.215.14"


def test_private_target_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(fence.FenceError, match="private"):
        config(monkeypatch, "10.0.0.5")


def test_lab_target_keeps_its_upstream(monkeypatch: pytest.MonkeyPatch) -> None:
    upstreams = {"shop.example": "host.docker.internal:3001"}
    target = config(monkeypatch, "10.0.0.5", lab_upstreams=upstreams)["targets"][0]
    assert "address" not in target
    assert target["upstream"] == "host.docker.internal:3001"


def test_gateway_still_refuses_a_private_address() -> None:
    target = {"scheme": "http", "host": "shop.example", "port": 80, "address": "10.0.0.5"}
    with pytest.raises(gateway.BlockedError, match="private"):
        gateway.connect(target, 1)
