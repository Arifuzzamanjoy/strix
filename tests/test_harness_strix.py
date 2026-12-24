"""Strix adapter: manifest and the SARIF lead count it now owns."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from harness.frameworks import strix


if TYPE_CHECKING:
    from pathlib import Path


def test_manifest_is_a_permissive_peer() -> None:
    assert strix.Strix.manifest.name == "strix"
    assert strix.Strix.manifest.kind == "peer"
    assert strix.Strix.manifest.commercial_ok is True
    assert strix.Strix.needs_llm_route is False  # Strix calls the model itself


def test_count_leads_ignores_negative_determinations(tmp_path: Path) -> None:
    sarif_dir = tmp_path / "strix_runs" / "t"
    sarif_dir.mkdir(parents=True)
    (sarif_dir / "findings.sarif").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "results": [
                            {"message": {"text": "SQLi — Requires further review"}},
                            {"message": {"text": "git exposure — Ruled out: none"}},
                            {"message": {"text": "headers — No issue identified"}},
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    # Only the one non-negative result counts as a lead.
    assert strix.count_leads(tmp_path) == 1


def test_count_leads_zero_without_sarif(tmp_path: Path) -> None:
    assert strix.count_leads(tmp_path) == 0
