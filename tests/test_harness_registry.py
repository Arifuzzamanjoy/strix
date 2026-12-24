"""Adapter registry (built-ins + entry-point discovery) and the licence gate."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from harness import frameworks
from harness.__main__ import license_gate
from harness.frameworks.base import Framework, Manifest, Outcome


if TYPE_CHECKING:
    from harness.frameworks.base import RunContext


class _Fake(Framework):
    name = "fake"
    manifest = Manifest(name="fake", kind="peer", license="MIT")

    def problems(self) -> list[str]:
        return []

    def start(self, run: RunContext) -> None:
        pass

    def poll(self) -> int | None:
        return 0

    def collect(self, run: RunContext) -> Outcome:
        return Outcome()


class _Shadow(_Fake):
    name = "strix"  # tries to shadow a built-in


def test_builtins_are_registered() -> None:
    assert set(frameworks.FRAMEWORKS) >= {"strix", "cairn"}


def test_registry_merges_discovered_but_builtins_win(monkeypatch: pytest.MonkeyPatch) -> None:
    entries = [
        SimpleNamespace(name="fake", load=lambda: _Fake),
        SimpleNamespace(name="strix", load=lambda: _Shadow),  # must not win
    ]
    monkeypatch.setattr(frameworks.metadata, "entry_points", lambda group: entries)  # noqa: ARG005
    registry = frameworks.registry()
    assert registry["fake"] is _Fake  # a third-party adapter is discovered
    assert registry["strix"] is frameworks.FRAMEWORKS["strix"]  # the built-in is kept


def test_registry_survives_a_bad_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> type[Framework]:
        raise ImportError("missing dependency")

    entries = [SimpleNamespace(name="broken", load=boom)]
    monkeypatch.setattr(frameworks.metadata, "entry_points", lambda group: entries)  # noqa: ARG005
    registry = frameworks.registry()  # a broken adapter is skipped, not fatal
    assert "broken" not in registry
    assert "strix" in registry


class _NonCommercial(_Fake):
    name = "research-only"
    manifest = Manifest(name="research-only", license="research-only", commercial_ok=False)


def test_license_gate_blocks_noncommercial_unless_opted_in() -> None:
    from harness.scope import ScopeError  # noqa: PLC0415

    with pytest.raises(ScopeError, match="research use only"):
        license_gate(_NonCommercial(), allow_noncommercial=False)
    license_gate(_NonCommercial(), allow_noncommercial=True)  # opt-in: no error
    license_gate(_Fake(), allow_noncommercial=False)  # permissive: always fine
