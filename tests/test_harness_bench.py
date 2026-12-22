"""Benchmark runner: config, grid, scoring and the results table."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from harness import bench


if TYPE_CHECKING:
    from pathlib import Path


def write_config(tmp_path: Path, **changes: object) -> Path:
    raw: dict[str, object] = {
        "target": "http://juice.test:3001",
        "scope": "scope-bench.json",
        "frameworks": ["cairn", "strix"],
        "models": ["openrouter/deepseek/deepseek-v4.1-flash", "openrouter/qwen/qwen4-35b-a3b"],
    }
    raw.update(changes)
    path = tmp_path / "bench.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def test_load_config_defaults(tmp_path: Path) -> None:
    cfg = bench.load_config(write_config(tmp_path))
    assert cfg.repeats == 1
    assert cfg.budget_usd == 1.0
    assert cfg.stop_at == pytest.approx(0.8)  # budget - margin


def test_load_config_rejects_missing_and_unknown(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"target": "x"}), encoding="utf-8")
    with pytest.raises(ValueError, match="missing"):
        bench.load_config(bad)
    with pytest.raises(ValueError, match="unknown"):
        bench.load_config(write_config(tmp_path, nonsense=1))


def test_build_grid_order_and_size(tmp_path: Path) -> None:
    cfg = bench.load_config(write_config(tmp_path, repeats=2))
    grid = bench.build_grid(cfg)
    assert len(grid) == 2 * 2 * 2
    # Cheapest-first: all cairn cells precede the first strix cell.
    first_strix = next(i for i, c in enumerate(grid) if c.framework == "strix")
    assert all(c.framework == "cairn" for c in grid[:first_strix])
    assert grid[0].tag == "cairn-deepseek-v4.1-flash-r1"


def test_leads_counts_sarif_and_facts(tmp_path: Path) -> None:
    run = tmp_path / "run"
    sarif_dir = run / "strix_runs" / "t"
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
    (run / "cairn-project.json").write_text(
        json.dumps(
            {"facts": [{"id": "origin"}, {"id": "goal"}, {"id": "f001"}, {"id": "f002"}]}
        ),
        encoding="utf-8",
    )
    # 1 non-negative SARIF item + 2 real facts (origin/goal excluded) == 3.
    assert bench.leads_for(run) == 3


def test_parse_run_reads_metrics(tmp_path: Path) -> None:
    run = tmp_path / "20260101-000000-cairn-abcd"
    run.mkdir()
    (run / "result.json").write_text(
        json.dumps({"ended": "finished", "minutes": 2.3, "key_spend_usd": 0.006}),
        encoding="utf-8",
    )
    (run / "requests.jsonl").write_text(
        "\n".join(
            json.dumps(e)
            for e in [
                {"kind": "target", "event": "forwarded"},
                {"kind": "target", "event": "forwarded"},
                {"kind": "target", "event": "blocked"},
                {"kind": "llm", "event": "forwarded"},
            ]
        ),
        encoding="utf-8",
    )
    row = bench.parse_run(run)
    assert row["forwarded"] == 2
    assert row["blocked"] == 1
    assert row["llm"] == 1
    assert row["key_spend"] == 0.006


def test_render_results_table(tmp_path: Path) -> None:
    cfg = bench.load_config(write_config(tmp_path))
    rows = [
        {
            "tag": "cairn-deepseek-v4.1-flash-r1",
            "ended": "finished",
            "minutes": 2.3,
            "forwarded": 97,
            "blocked": 0,
            "leads": 11,
            "key_spend": 0.006,
        }
    ]
    table = bench.render_results(cfg, rows, 0.006)
    assert "cairn-deepseek-v4.1-flash-r1" in table
    assert "| 97 |" in table
    assert "(manual)" in table  # confirmed left for human review
    assert "Total measured key spend: $0.0060" in table
