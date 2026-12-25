"""Framework adapters and the registry that resolves them.

Add a built-in adapter by writing a ``Framework`` and listing it in ``_BUILTIN``. A
third-party or external adapter can instead register through the entry-point group
``strix_harness.frameworks`` without editing this file; built-ins win on a name clash so a
packaged adapter can never shadow Strix or Cairn.
"""

from __future__ import annotations

from importlib import metadata

from harness.frameworks.base import Framework, Manifest, Outcome, RunContext
from harness.frameworks.cairn import Cairn
from harness.frameworks.dspy_agent import DspyAgent
from harness.frameworks.strix import Strix


ENTRY_POINT_GROUP = "strix_harness.frameworks"

_BUILTIN: dict[str, type[Framework]] = {
    Strix.name: Strix,
    Cairn.name: Cairn,
    DspyAgent.name: DspyAgent,
}


def _discovered() -> dict[str, type[Framework]]:
    """Adapters packaged by other projects and advertised through the entry-point group."""
    found: dict[str, type[Framework]] = {}
    for entry in metadata.entry_points(group=ENTRY_POINT_GROUP):
        try:
            adapter = entry.load()
        except (ImportError, AttributeError, TypeError, ValueError):
            continue
        if isinstance(adapter, type) and issubclass(adapter, Framework):
            found.setdefault(adapter.name, adapter)
    return found


def registry() -> dict[str, type[Framework]]:
    """Built-in adapters plus any discovered ones; built-ins take precedence on a clash."""
    return {**_discovered(), **_BUILTIN}


FRAMEWORKS: dict[str, type[Framework]] = registry()

__all__ = [
    "ENTRY_POINT_GROUP",
    "FRAMEWORKS",
    "Framework",
    "Manifest",
    "Outcome",
    "RunContext",
    "registry",
]
