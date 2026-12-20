"""Framework adapters. Add one by writing a Framework and listing it here."""

from __future__ import annotations

from harness.frameworks.base import Framework, Outcome, RunContext
from harness.frameworks.cairn import Cairn
from harness.frameworks.strix import Strix


FRAMEWORKS: dict[str, type[Framework]] = {"strix": Strix, "cairn": Cairn}

__all__ = ["FRAMEWORKS", "Framework", "Outcome", "RunContext"]
