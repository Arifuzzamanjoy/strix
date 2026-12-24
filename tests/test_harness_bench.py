"""Benchmark runner: config, grid, scoring and the results table."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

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
    # The table carries the fixed columns plus an audit-only field for the proven names.
    assert list(table[0]) == [*bench.COLUMNS, bench.AUDIT_COLUMN]
    row = table[0]
    assert row["Framework"] == "cairn"
    assert row["Model"] == "deepseek-v4.1-flash"  # provider prefix dropped
    assert row["Requests sent to Juice Shop"] == "97"
    assert row["Unproven suspicions"] == "11"
    assert row["Model cost (USD)"] == "0.0060"
    assert row["Proven flaws (with evidence)"] == ""  # no fresh-target tracking in this row
    assert row[bench.AUDIT_COLUMN] == ""

    csv_path = tmp_path / "results.csv"
    bench.write_csv(csv_path, table)
    header, first = csv_path.read_text(encoding="utf-8").splitlines()[:2]
    assert header == ",".join(bench.COLUMNS)  # audit column stays out of the CSV
    assert "deepseek-v4.1-flash" in first

    json_path = tmp_path / "results.json"
    bench.write_json(json_path, table)
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded == table  # results.json keeps the audit field


def test_table_rows_shows_proven_count_and_names(tmp_path: Path) -> None:
    row = {
        **sample_rows()[0],
        "proven": 2,
        "proven_challenges": [
            {"key": "confidentialDocumentChallenge", "name": "Confidential Document"},
            {"key": "loginAdminChallenge", "name": "Login Admin"},
        ],
    }
    table = bench.table_rows([row])
    record = table[0]
    assert record["Proven flaws (with evidence)"] == "2"  # the count goes in the column
    assert record[bench.AUDIT_COLUMN] == "Confidential Document; Login Admin"

    # The names reach results.json but not the CSV (which keeps to the fixed columns).
    bench.write_csv(tmp_path / "r.csv", table)
    csv_text = (tmp_path / "r.csv").read_text(encoding="utf-8")
    assert "Confidential Document" not in csv_text
    bench.write_json(tmp_path / "r.json", table)
    assert "Confidential Document" in (tmp_path / "r.json").read_text(encoding="utf-8")

    # A count of zero is still shown (the run proved nothing, which is a real result).
    zero = bench.table_rows([{**sample_rows()[0], "proven": 0, "proven_challenges": []}])[0]
    assert zero["Proven flaws (with evidence)"] == "0"
    assert zero[bench.AUDIT_COLUMN] == ""


def test_cell_budget_caps_at_remaining_and_then_stops(tmp_path: Path) -> None:
    cfg = bench.load_config(
        write_config(tmp_path, budget_usd=0.20, margin_usd=0.04, min_cell_usd=0.02)
    )
    assert cfg.stop_at == pytest.approx(0.16)
    assert cfg.cell_budget(0.0, 0.10) == pytest.approx(0.10)  # capped by the per-run cap
    assert cfg.cell_budget(0.10, 0.10) == pytest.approx(0.06)  # capped by what the grid has left
    assert cfg.cell_budget(0.15, 0.10) is None  # too little left -> stop the grid
    assert cfg.cell_budget(0.20, 0.10) is None


def test_scope_budget_reads_file_else_default(tmp_path: Path) -> None:
    good = tmp_path / "scope.json"
    good.write_text(json.dumps({"max_budget_usd": 0.15}), encoding="utf-8")
    assert bench.scope_budget(str(good)) == pytest.approx(0.15)
    assert bench.scope_budget(str(tmp_path / "missing.json")) == bench.DEFAULT_SCOPE_BUDGET


def test_run_cell_forwards_max_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, list[str]] = {}

    def fake_run(command: list[str], **_: Any) -> SimpleNamespace:
        captured["command"] = command
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(bench.subprocess, "run", fake_run)
    cfg = bench.load_config(write_config(tmp_path))
    bench.run_cell(cfg, bench.Cell("strix", "openrouter/x", 1), dry_run=False, max_budget=0.07)
    command = captured["command"]
    assert command[command.index("--max-budget") + 1] == "0.070000"
    bench.run_cell(cfg, bench.Cell("strix", "openrouter/x", 1), dry_run=False)
    assert "--max-budget" not in captured["command"]  # absent when no cap is given


def test_grid_total_stays_within_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Mock run, no real spend: even worst-case cells never push the total over budget."""
    (tmp_path / "scope-bench.json").write_text(
        json.dumps({"max_budget_usd": 0.10}), encoding="utf-8"
    )
    cfg_path = write_config(
        tmp_path,
        budget_usd=0.20,
        margin_usd=0.04,  # stop_at 0.16
        min_cell_usd=0.02,
        frameworks=["strix"],
        models=["openrouter/a", "openrouter/b", "openrouter/c"],  # 3 cells
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(bench, "RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr(bench, "model_settings", lambda: ("openrouter/a", "key", None))
    monkeypatch.setattr(bench, "newest_run", lambda *_a, **_k: None)

    state = {"spent": 0.0}
    budgets: list[float] = []
    monkeypatch.setattr(bench, "key_spent", lambda _key: state["spent"])

    def fake_run_cell(
        _cfg: bench.BenchConfig,
        _cell: bench.Cell,
        *,
        dry_run: bool,  # noqa: ARG001  (kwarg name must match run_cell)
        max_budget: float | None = None,
    ) -> int:
        assert max_budget is not None
        budgets.append(max_budget)
        state["spent"] += max_budget  # worst case: the cell spends its whole budget
        return 0

    monkeypatch.setattr(bench, "run_cell", fake_run_cell)

    assert bench.main(["--config", str(cfg_path)]) == 0
    # Cell 1 gets the per-run cap; cell 2 is trimmed to what is left; then the grid stops.
    assert budgets == [pytest.approx(0.10), pytest.approx(0.06)]
    assert state["spent"] <= 0.20  # the old bug let 3 x 0.10 = 0.30 through


def test_main_resets_and_counts_proven(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fresh target per cell, proven counted from the challenge diff, no Docker or spend."""
    from harness.lab import Challenge  # noqa: PLC0415  (local to this test's doubles)

    (tmp_path / "scope-bench.json").write_text(
        json.dumps({"max_budget_usd": 0.15}), encoding="utf-8"
    )
    out_dir = tmp_path / "out"
    cfg_path = write_config(
        tmp_path,
        frameworks=["strix"],
        models=["openrouter/a", "openrouter/b"],  # two cells
        fresh_target=True,
        out=str(out_dir),
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(bench, "RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr(bench, "model_settings", lambda: ("openrouter/a", "key", None))
    monkeypatch.setattr(bench, "key_spent", lambda _key: 0.0)
    monkeypatch.setattr(bench, "newest_run", lambda *_a, **_k: None)
    monkeypatch.setattr(bench, "run_cell", lambda *_a, **_k: 0)

    resets = {"n": 0}

    class FakeShop:
        def __init__(self, **_: object) -> None:
            pass

        def reset(self) -> list[Challenge]:
            resets["n"] += 1
            return []  # a fresh target has nothing solved

        def solved(self) -> list[Challenge]:
            return [Challenge("confidentialDocumentChallenge", "Confidential Document")]

    monkeypatch.setattr(bench, "JuiceShop", FakeShop)

    assert bench.main(["--config", str(cfg_path)]) == 0

    assert resets["n"] == 2  # the target is rebuilt fresh before every cell
    rows = [json.loads(line) for line in (out_dir / "rows.jsonl").read_text().splitlines()]
    assert [r["proven"] for r in rows] == [1, 1]  # each cell proves its own one challenge
    assert rows[0]["proven_challenges"][0]["name"] == "Confidential Document"
    results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert results[0]["Proven flaws (with evidence)"] == "1"
    assert results[0][bench.AUDIT_COLUMN] == "Confidential Document"
