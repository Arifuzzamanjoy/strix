"""Benchmark runner: config, grid, scoring and the results table."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from harness import bench


if TYPE_CHECKING:
    from pathlib import Path


# Held before the autouse fixture below replaces the module attribute, so the one test that
# exercises the real ledger still reaches it.
HOUR_LEDGER = bench.hour_ledger


@pytest.fixture(autouse=True)
def _no_settle_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drop the usage-meter settle delay; unit tests stub the meter, so it never moves."""
    monkeypatch.setattr(bench, "SETTLE_INTERVAL", 0.0)


@pytest.fixture(autouse=True)
def _no_hour_ledger(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the hour check out of the way of every other test.

    ``main`` reads the engagement's real ledger under ``.pentest-state``, so without this a run
    of the suite would pass or fail depending on how many benchmark hours this machine has used.
    The tests for the check itself call ``hour_warning`` directly.
    """
    monkeypatch.setattr(bench, "hour_ledger", lambda _scope: {})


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


def test_lab_for_defaults_to_the_bridge_gateway(tmp_path: Path) -> None:
    lab = bench.lab_for(bench.load_config(write_config(tmp_path)))
    assert lab.bind == bench.DEFAULT_HOST
    assert lab.host == bench.DEFAULT_HOST


def test_lab_for_carries_a_configured_bind_and_host(tmp_path: Path) -> None:
    # Docker Desktop (and WSL2) cannot publish on the bridge gateway, so the bind and the
    # scorer's address are configurable instead of needing the harness patched.
    cfg = bench.load_config(
        write_config(tmp_path, juice_bind="127.0.0.1", juice_host="127.0.0.1", juice_port=3011)
    )
    lab = bench.lab_for(cfg)
    assert (lab.bind, lab.host, lab.port) == ("127.0.0.1", "127.0.0.1", 3011)
    assert lab.api() == "http://127.0.0.1:3011"


def test_settled_key_spend_waits_for_the_meter_to_stop_moving(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # OpenRouter's meter lags, so the reading right after a run can miss the run's own cost;
    # the recorded total is the one the meter comes to rest on.
    readings = iter([1.0, 1.02, 1.03, 1.03])
    monkeypatch.setattr(bench, "key_spent", lambda _k: next(readings))
    assert bench.settled_key_spend("k") == pytest.approx(1.03)


def test_settled_key_spend_gives_up_at_the_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    # A meter that never settles must not hang the benchmark: with no time left to poll, the
    # first reading is recorded rather than waiting for agreement that never comes.
    climbing = iter([1.0 + i / 100 for i in range(10)])
    monkeypatch.setattr(bench, "key_spent", lambda _k: next(climbing))
    assert bench.settled_key_spend("k", timeout=0.0) == pytest.approx(1.0)


def test_settled_key_spend_without_a_usage_api(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bench, "key_spent", lambda _k: None)
    assert bench.settled_key_spend("k") is None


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
        json.dumps({"ended": "finished", "minutes": 2.3, "key_spend_usd": 0.006, "leads": 5}),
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
    assert row["leads"] == 5  # read straight from result.json, written by the adapter


def sample_rows() -> list[dict[str, object]]:
    return [
        {
            "tag": "cairn-deepseek-v4.1-flash-r1",
            "framework": "cairn",
            "model": "openrouter/deepseek/deepseek-v4.1-flash",
            "repeat": 1,
            "ended": "finished",
            "minutes": 2.3,
            "forwarded": 97,
            "blocked": 0,
            "leads": 11,
            "key_spend": 0.006,
            "mode": "non-invasive",
            "image": "bkimminich/juice-shop:v17.1.0",
        }
    ]


def proven_rows() -> list[dict[str, object]]:
    """Two repeats of one framework+model cell that proved different counts."""
    base = {
        "framework": "strix",
        "model": "openrouter/qwen/qwen4-35b-a3b",
        "mode": "active",
        "image": "bkimminich/juice-shop:v17.1.0",
    }
    return [
        {**base, "repeat": 1, "proven": 4, "proven_page_visit": 1, "leads": 6, "key_spend": 0.008},
        {**base, "repeat": 2, "proven": 6, "proven_page_visit": 3, "leads": 10, "key_spend": 0.012},
    ]


def test_aggregate_summarises_repeats() -> None:
    agg = bench.aggregate(proven_rows())
    assert len(agg) == 1  # the two repeats collapse into one cell
    cell = agg[0]
    assert cell["framework"] == "strix"
    assert cell["runs"] == 2
    assert cell["proven_mean"] == pytest.approx(5.0)  # (4 + 6) / 2
    assert (cell["proven_min"], cell["proven_max"]) == (4, 6)
    assert cell["page_visit_mean"] == pytest.approx(2.0)  # (1 + 3) / 2
    assert cell["leads_mean"] == pytest.approx(8.0)  # (6 + 10) / 2
    assert cell["cost_mean"] == pytest.approx(0.01)  # (0.008 + 0.012) / 2
    assert cell["mode"] == "active"


def test_aggregate_leaves_proven_blank_when_untracked() -> None:
    # sample_rows() never tracked a fresh target, so there is no proven count to average.
    cell = bench.aggregate(sample_rows())[0]
    assert cell["proven_min"] is None
    assert cell["proven_mean"] == 0.0  # mean of an empty list, rendered blank downstream


def test_render_results_table(tmp_path: Path) -> None:
    cfg = bench.load_config(write_config(tmp_path))
    table = bench.render_results(cfg, proven_rows(), 0.02)
    # Plain, client-readable headers for the aggregated table.
    assert "| Framework | Model | Runs | Proven (mean) | Proven (range) |" in table
    assert "Of which page-visit (mean)" in table
    assert "Unproven (mean)" in table
    # The provider prefix is dropped and the two repeats are summarised on one line.
    assert "| strix | qwen4-35b-a3b | 2 | 5.0 | 4-6 | 2.0 |" in table
    assert "Total measured model cost: $0.0200" in table


def test_summary_table_and_exports(tmp_path: Path) -> None:
    table = bench.summary_table(bench.aggregate(proven_rows()))
    assert list(table[0]) == list(bench.SUMMARY_COLUMNS)
    row = table[0]
    assert row["Framework"] == "strix"
    assert row["Model"] == "qwen4-35b-a3b"  # provider prefix dropped
    assert row["Runs"] == "2"
    assert row["Proven (mean)"] == "5.0"
    assert row["Proven (range)"] == "4-6"
    assert row["Of which page-visit (mean)"] == "2.0"
    assert row["Unproven (mean)"] == "8.0"
    assert row["Model cost (mean USD)"] == "0.0100"
    assert row["Mode"] == "active"

    csv_path = tmp_path / "results.csv"
    bench.write_csv(csv_path, table)
    header, first = csv_path.read_text(encoding="utf-8").splitlines()[:2]
    assert header == ",".join(bench.SUMMARY_COLUMNS)
    assert "qwen4-35b-a3b" in first

    json_path = tmp_path / "results.json"
    bench.write_json(json_path, table)
    assert json.loads(json_path.read_text(encoding="utf-8")) == table


def test_summary_blanks_proven_when_untracked() -> None:
    # A cell with no fresh-target tracking shows blank proven cells, not a false 0.
    row = bench.summary_table(bench.aggregate(sample_rows()))[0]
    assert row["Proven (mean)"] == ""
    assert row["Proven (range)"] == ""
    assert row["Of which page-visit (mean)"] == ""
    assert row["Unproven (mean)"] == "11.0"


def test_single_proven_run_shows_count_as_range() -> None:
    # One repeat that proved exactly one challenge: mean 1.0 and a collapsed range of "1".
    row = bench.summary_table(
        bench.aggregate(
            [
                {
                    "framework": "strix",
                    "model": "openrouter/a",
                    "repeat": 1,
                    "proven": 1,
                    "proven_page_visit": 0,
                    "leads": 3,
                    "key_spend": 0.005,
                }
            ]
        )
    )[0]
    assert row["Proven (mean)"] == "1.0"
    assert row["Proven (range)"] == "1"  # min == max collapses to a single number
    assert row["Of which page-visit (mean)"] == "0.0"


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
    assert rows[0]["proven_page_visit"] == 0  # a crafted read, not a plain page visit
    # Two cells on two different models -> two summary rows, each a single proving run.
    results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert {r["Model"] for r in results} == {"a", "b"}
    assert all(r["Runs"] == "1" for r in results)
    assert all(r["Proven (mean)"] == "1.0" and r["Proven (range)"] == "1" for r in results)
    assert all(r["Of which page-visit (mean)"] == "0.0" for r in results)


def test_reused_out_dir_starts_rows_fresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rows.jsonl left by an earlier run is cleared, so it matches the rebuilt RESULTS.md."""
    (tmp_path / "scope-bench.json").write_text(
        json.dumps({"max_budget_usd": 0.15}), encoding="utf-8"
    )
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "rows.jsonl").write_text(
        json.dumps({"tag": "stale-from-a-previous-run", "framework": "strix"}) + "\n",
        encoding="utf-8",
    )
    cfg_path = write_config(
        tmp_path, frameworks=["strix"], models=["openrouter/a"], out=str(out_dir)
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(bench, "RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr(bench, "model_settings", lambda: ("openrouter/a", "key", None))
    monkeypatch.setattr(bench, "key_spent", lambda _key: 0.0)
    monkeypatch.setattr(bench, "newest_run", lambda *_a, **_k: None)
    monkeypatch.setattr(bench, "run_cell", lambda *_a, **_k: 0)

    assert bench.main(["--config", str(cfg_path)]) == 0

    tags = [json.loads(line)["tag"] for line in (out_dir / "rows.jsonl").read_text().splitlines()]
    assert "stale-from-a-previous-run" not in tags  # the old detail record was not carried over
    assert tags == ["strix-a-r1"]  # only this run's single cell remains


def test_run_spend_prefers_the_gateway_over_the_lagging_meter() -> None:
    # The meter read 0.0 because it had not caught up; the gateway measured the real cost.
    result = {"gateway_spend_usd": 0.0046, "key_spend_usd": 0.0}
    assert bench._run_spend(result) == pytest.approx(0.0046)


def test_run_spend_falls_back_to_the_meter() -> None:
    # No per-response cost reported, so the key delta is all there is.
    assert bench._run_spend({"gateway_spend_usd": None, "key_spend_usd": 0.02}) == pytest.approx(
        0.02
    )


def test_run_spend_is_none_when_neither_is_known() -> None:
    assert bench._run_spend({"gateway_spend_usd": None, "key_spend_usd": None}) is None


def test_environment_manifest_records_what_produced_the_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A results table alone cannot be matched to the bits that produced it, so the commit,
    # the image digests and the daemon are recorded next to it.
    monkeypatch.setattr(bench, "_command", lambda *_a: "stub")
    monkeypatch.setattr(bench, "_diff_hash", lambda: "cafe")
    monkeypatch.setattr(bench, "image_digests", lambda names: {n: "sha256:abc" for n in names if n})
    manifest = bench.environment_manifest(bench.load_config(write_config(tmp_path)))
    # A dirty tree is recorded by the hash of its diff, so two runs off the same commit with
    # different uncommitted edits do not read as the same code.
    assert manifest["git"] == {"commit": "stub", "dirty": True, "diff_sha256": "cafe"}
    assert manifest["docker"] == "stub"
    assert manifest["config"]["frameworks"] == ["cairn", "strix"]
    assert all(d.startswith("sha256:") for d in manifest["images"].values())


def test_image_digests_falls_back_to_the_image_id(monkeypatch: pytest.MonkeyPatch) -> None:
    # A locally built image has no repo digest, so its id identifies it instead.
    calls: list[str] = []

    def fake(*args: str) -> str:
        calls.append(args[-1])
        return "" if "RepoDigests" in args[-1] else "sha256:localid"

    monkeypatch.setattr(bench, "_command", fake)
    assert bench.image_digests(["local-image", ""]) == {"local-image": "sha256:localid"}
    assert any("RepoDigests" in c for c in calls)


def test_ceiling_reports_the_solvable_count() -> None:
    target = SimpleNamespace(enablement=lambda: (91, 107))
    assert bench._ceiling(target) == " (91 of 107 challenges solvable here)"


def test_ceiling_is_silent_for_a_target_that_cannot_say() -> None:
    assert bench._ceiling(SimpleNamespace()) == ""
    assert bench._ceiling(None) == ""


LEDGER = {
    "engagement": "bench",
    "used_hours": 1.0,
    "hours_left": 2.0,
    "max_hours_total": 3.0,
    "max_hours_per_run": 0.1,
    "ledger": "/state/bench.hours.json",
}


def test_hour_warning_is_silent_when_the_hours_cover_the_grid() -> None:
    assert bench.hour_warning(LEDGER, cells=20) == ""


def test_hour_warning_names_how_many_cells_the_hours_left_cover() -> None:
    # 2.0h left at 0.1h a run covers 20 of 40 cells. The rest get a shorter deadline from
    # scope.deadline without failing, and the grid runs frameworks in the order listed, so
    # the shortening lands on the last framework and reads as that framework doing less.
    warning = bench.hour_warning(LEDGER, cells=40)
    assert warning.startswith("warning:")
    assert "20 of 40 cells" in warning
    assert "/state/bench.hours.json" in warning


def test_hour_warning_stops_a_grid_with_no_room_for_one_full_run() -> None:
    spent = {**LEDGER, "used_hours": 2.95, "hours_left": 0.05}
    warning = bench.hour_warning(spent, cells=1)
    assert warning.startswith("stop:")


def test_hour_warning_is_silent_without_a_readable_scope() -> None:
    assert bench.hour_warning({}, cells=10) == ""


def test_hour_ledger_reports_what_the_engagement_has_spent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "engagement": "ledger-test",
                "domains": ["juice.test"],
                "window": {"start": "00:00", "end": "23:59"},
                "valid_until": "2099-01-01",
                "max_hours_total": 3,
                "max_hours_per_run": 0.1,
            }
        ),
        encoding="utf-8",
    )
    state = tmp_path / "state"
    monkeypatch.setattr(bench, "STATE_DIR", state)
    bench.HourLedger(state, "ledger-test").record("abcd1234", 1800.0)
    ledger = HOUR_LEDGER(str(scope))
    assert ledger["engagement"] == "ledger-test"
    assert ledger["used_hours"] == pytest.approx(0.5)
    assert ledger["hours_left"] == pytest.approx(2.5)


def test_main_stops_when_the_engagement_has_no_hours_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bench, "hour_ledger", lambda _scope: {**LEDGER, "hours_left": 0.0})
    monkeypatch.setattr(bench, "run_cell", lambda *_a, **_k: pytest.fail("no cell may start"))
    config = write_config(tmp_path, out=str(tmp_path / "out"), mock=True)
    assert bench.main(["--config", str(config)]) == 2


def test_run_cell_records_the_catalog_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, dict[str, str]] = {}

    def fake_run(_command: list[str], **kwargs: Any) -> SimpleNamespace:
        captured["env"] = kwargs["env"]
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(bench.subprocess, "run", fake_run)
    # Exported in the shell, where it used to decide what a grid measured without leaving a
    # trace in the results. The config wins, either way.
    monkeypatch.setenv("DSPY_CATALOG", "0")
    cfg = bench.load_config(write_config(tmp_path))
    assert cfg.dspy_catalog is True
    bench.run_cell(cfg, bench.Cell("dspy", "openrouter/x", 1), dry_run=True)
    assert captured["env"]["DSPY_CATALOG"] == "1"

    cfg = bench.load_config(write_config(tmp_path, dspy_catalog=False))
    bench.run_cell(cfg, bench.Cell("dspy", "openrouter/x", 1), dry_run=True)
    assert captured["env"]["DSPY_CATALOG"] == "0"


def test_results_say_a_dspy_row_is_not_a_discovery_score(tmp_path: Path) -> None:
    cfg = bench.load_config(write_config(tmp_path, frameworks=["dspy"]))
    rows = [{"framework": "dspy", "model": "m", "proven": 10, "leads": 8, "key_spend": 0.003}]
    assert "not a discovery score" in bench.render_results(cfg, rows, 0.003)
    off = bench.load_config(write_config(tmp_path, frameworks=["dspy"], dspy_catalog=False))
    rendered = bench.render_results(off, rows, 0.003)
    assert "not a discovery score" not in rendered
    assert "dspy_catalog" in rendered
    # Nothing to say about the catalog when no dspy cell ran.
    cairn = bench.load_config(write_config(tmp_path, frameworks=["cairn"]))
    assert "catalog" not in bench.render_results(cairn, rows, 0.003)


def test_runs_column_says_when_the_means_are_over_fewer_runs() -> None:
    # A cell whose run never wrote a result still counts as a run, but the means divide by
    # only the runs that have the number, so the column has to say so.
    group = [
        {"framework": "dspy", "model": "m", "proven": 10, "leads": 8},
        {"framework": "dspy", "model": "m", "proven": 8, "leads": 6},
        {"framework": "dspy", "model": "m", "rc": 2},
    ]
    summary = bench.aggregate(group)[0]
    assert summary["runs"] == 3
    assert summary["proven_runs"] == 2
    assert bench.summary_table([summary])[0]["Runs"] == "2 of 3"


def test_runs_column_is_a_plain_count_when_every_run_scored() -> None:
    group = [{"framework": "dspy", "model": "m", "proven": 10, "leads": 8}]
    assert bench.summary_table(bench.aggregate(group))[0]["Runs"] == "1"


def test_dry_run_exit_is_loud_when_a_cell_failed() -> None:
    """A dry run whose cells failed must not exit 0.

    It used to: every cell could report rc=1 -- Docker unreachable, the agent image missing --
    and the command still exited 0, so a pre-flight that trusted the status reported ready for a
    grid that could not run.
    """
    assert bench.dry_run_exit(0, 4) == 0
    assert bench.dry_run_exit(1, 4) == 1
    assert bench.dry_run_exit(4, 4) == 1


def test_dry_run_leaves_an_earlier_grids_rows_alone(tmp_path: Path) -> None:
    """A --dry-run must create, change and delete nothing in the config's out directory.

    open_run_dir cleared rows.jsonl before main() had decided whether to run anything, so
    checking a config with --dry-run threw away the rows of the last real grid that wrote
    there -- and the guide tells people to use --dry-run to check their setup.
    """
    out = tmp_path / "out"
    out.mkdir()
    rows = out / "rows.jsonl"
    rows.write_text('{"tag": "earlier run"}\n', encoding="utf-8")
    cfg = bench.load_config(write_config(tmp_path, out=str(out)))

    bench.open_run_dir(cfg, "stamp", dry_run=True)
    assert rows.read_text(encoding="utf-8") == '{"tag": "earlier run"}\n'

    # a real run still starts the detail record fresh, which is the documented behaviour
    bench.open_run_dir(cfg, "stamp")
    assert not rows.exists()


def test_dry_run_does_not_create_the_out_directory(tmp_path: Path) -> None:
    """Checking a config should not leave a directory behind either."""
    out = tmp_path / "never-made"
    cfg = bench.load_config(write_config(tmp_path, out=str(out)))
    bench.open_run_dir(cfg, "stamp", dry_run=True)
    assert not out.exists()


def test_a_run_that_produced_no_result_is_not_scored_as_zero() -> None:
    """A refused run leaves no run directory, so it has no proven count -- not a count of 0.

    record_proven used to be called for it anyway, writing proven 0 and pulling the cell's mean
    down with a run that never happened, although aggregate() says such runs are left out.
    """
    board = SimpleNamespace(solved=list)
    scored: dict[str, Any] = {}
    bench.record_proven(board, [], scored)
    assert scored["proven"] == 0  # a run that did happen and found nothing

    # aggregate() counts only the rows that carry a figure
    rows = [
        {"framework": "dspy", "model": "m", "proven": 3},
        {"framework": "dspy", "model": "m"},  # refused: no result, so no proven key
    ]
    (cell,) = bench.aggregate(rows)
    assert cell["runs"] == 2
    assert cell["proven_mean"] == pytest.approx(3.0)


def test_a_refused_cell_writes_no_proven_figure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end: a cell that exits non-zero and leaves no run directory is left unscored."""
    from harness.lab import Challenge  # noqa: PLC0415  (local to this test's doubles)

    (tmp_path / "scope-bench.json").write_text(
        json.dumps({"max_budget_usd": 0.15}), encoding="utf-8"
    )
    out_dir = tmp_path / "out"
    cfg_path = write_config(
        tmp_path,
        frameworks=["strix"],
        models=["openrouter/a"],
        fresh_target=True,
        out=str(out_dir),
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(bench, "RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr(bench, "model_settings", lambda: ("openrouter/a", "key", None))
    monkeypatch.setattr(bench, "key_spent", lambda _key: 0.0)
    monkeypatch.setattr(bench, "newest_run", lambda *_a, **_k: None)
    monkeypatch.setattr(bench, "run_cell", lambda *_a, **_k: 1)  # refused

    class FakeShop:
        def __init__(self, **_: object) -> None:
            pass

        def reset(self) -> list[Challenge]:
            return []

        def solved(self) -> list[Challenge]:  # the target would report one solved
            return [Challenge("confidentialDocumentChallenge", "Confidential Document")]

    monkeypatch.setattr(bench, "JuiceShop", FakeShop)
    assert bench.main(["--config", str(cfg_path)]) == 0

    (row,) = [json.loads(line) for line in (out_dir / "rows.jsonl").read_text().splitlines()]
    assert row["rc"] == 1
    assert "proven" not in row  # it used to be 0, and dragged the mean down
