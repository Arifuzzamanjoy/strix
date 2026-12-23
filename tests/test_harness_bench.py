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
        json.dumps({"facts": [{"id": "origin"}, {"id": "goal"}, {"id": "f001"}, {"id": "f002"}]}),
        encoding="utf-8",
    )
    # 1 non-negative SARIF item + 2 real facts (origin/goal excluded) == 3.
    assert bench.leads_for(run) == 3


def test_leads_counts_cairn_enumerated_findings(tmp_path: Path) -> None:
    # Cairn records one summary fact that enumerates its findings as "(1) ... (N)";
    # the count must follow the enumeration, not the single fact.
    run = tmp_path / "run"
    run.mkdir()
    (run / "cairn-project.json").write_text(
        json.dumps(
            {
                "facts": [
                    {"id": "origin"},
                    {"id": "goal"},
                    {
                        "id": "f001",
                        "description": (
                            "Confirmed weaknesses: (1) SQL injection; (2) directory listing; "
                            "(3) OAuth clientId leak (1005-abc not a count); (4) weak MD5."
                        ),
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    # Four enumerated findings, despite only one fact and a non-count "(1005-abc...)".
    assert bench.leads_for(run) == 4


def test_rows_spend_sums_measured_costs_ignoring_missing() -> None:
    rows = [
        {"key_spend": 0.05},
        {"key_spend": 0.1},
        {"rc": 1},  # a cell that produced no run dir has no key_spend
        {"key_spend": None},
    ]
    assert bench.rows_spend(rows) == pytest.approx(0.15)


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


def sample_rows() -> list[dict[str, object]]:
    return [
        {
            "tag": "cairn-deepseek-v4.1-flash-r1",
            "framework": "cairn",
            "model": "openrouter/deepseek/deepseek-v4.1-flash",
            "ended": "finished",
            "minutes": 2.3,
            "forwarded": 97,
            "blocked": 0,
            "leads": 11,
            "key_spend": 0.006,
        }
    ]


def test_render_results_table(tmp_path: Path) -> None:
    cfg = bench.load_config(write_config(tmp_path))
    table = bench.render_results(cfg, sample_rows(), 0.006)
    # Plain, client-readable headers.
    assert "| Framework | Model | Run result |" in table
    assert "Proven flaws (with evidence)" in table
    assert "Unproven suspicions" in table
    # Framework and model are split into their own columns.
    assert "| cairn | deepseek-v4.1-flash | finished |" in table
    assert "| 97 |" in table
    assert "Total measured model cost: $0.0060" in table


def test_table_rows_and_exports(tmp_path: Path) -> None:
    table = bench.table_rows(sample_rows())
    assert list(table[0]) == list(bench.COLUMNS)
    row = table[0]
    assert row["Framework"] == "cairn"
    assert row["Model"] == "deepseek-v4.1-flash"  # provider prefix dropped
    assert row["Requests sent to Juice Shop"] == "97"
    assert row["Unproven suspicions"] == "11"
    assert row["Model cost (USD)"] == "0.0060"
    assert row["Proven flaws (with evidence)"] == ""  # left for human review

    csv_path = tmp_path / "results.csv"
    bench.write_csv(csv_path, table)
    header, first = csv_path.read_text(encoding="utf-8").splitlines()[:2]
    assert header == ",".join(bench.COLUMNS)  # no column name contains a comma
    assert "deepseek-v4.1-flash" in first

    json_path = tmp_path / "results.json"
    bench.write_json(json_path, table)
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded == table
