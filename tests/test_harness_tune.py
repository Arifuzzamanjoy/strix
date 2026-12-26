"""Optimizer bench loop (harness.tune): scoring, trial wiring, budget guard, report."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from harness import tune
from harness.frameworks.dspy_agent import SAVED as DSPY_FINDINGS
from harness.lab import Challenge
from harness.optimize import Feedback, ReflectiveOptimizer, RunConfig, Score


if TYPE_CHECKING:
    import pytest


class _FakeLab:
    """A stand-in Juice Shop: reset() clears, solved() returns a fixed set."""

    def __init__(self, solved: list[Challenge]) -> None:
        self._solved = solved

    def reset(self) -> list[Challenge]:
        return []

    def solved(self) -> list[Challenge]:
        return self._solved


def _tuner(
    lab: _FakeLab, *, mock: bool = True, baseline: float | None = None, stop_at: float = 0.0
) -> tune.Tuner:
    return tune.Tuner(
        scope="scope.json",
        target="http://juice.test:3001",
        model="openrouter/openai/gpt-4o-mini",
        mock=mock,
        lab=lab,  # type: ignore[arg-type]
        stop_at=stop_at,
        scope_cap=0.15,
        key="k",
        baseline=baseline,
        min_trial_usd=0.001,
        trials=[],
    )


def test_score_from_coerces_leads_and_cost() -> None:
    assert tune.score_from(3, {"leads": 7, "key_spend": 0.01}) == Score(3, 7, 0.01)
    # Missing or wrong-typed fields fall back to zero, not an error.
    assert tune.score_from(2, {"leads": None, "key_spend": "x"}) == Score(2, 0, 0.0)
    assert tune.score_from(0, {}) == Score(0, 0, 0.0)


def test_run_once_scores_proven_and_records_trial(monkeypatch: pytest.MonkeyPatch) -> None:
    lab = _FakeLab([Challenge("a", "Alpha"), Challenge("b", "Bravo")])
    calls: list[str] = []
    monkeypatch.setattr(tune, "run_dspy", lambda *_a, **_k: calls.append("ran") or 0)
    monkeypatch.setattr(tune, "newest_run", lambda _f, _a: Path("run"))
    monkeypatch.setattr(tune, "parse_run", lambda _p: {"leads": 9, "key_spend": 0.002})

    tuner = _tuner(lab)
    score = tuner.run_once(RunConfig(instruction="go", label="base"))
    assert score == Score(proven=2, leads=9, cost_usd=0.002)
    assert calls == ["ran"]  # the run actually happened
    assert tuner.trials[0].label == "base"
    assert tuner.trials[0].proven == 2
    assert tuner.trials[0].skipped is False


def test_run_once_skips_when_budget_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    lab = _FakeLab([Challenge("a", "Alpha")])
    ran: list[str] = []
    monkeypatch.setattr(tune, "run_dspy", lambda *_a, **_k: ran.append("ran") or 0)
    # The guard reads the gateway spend already run up, not the lagging key meter: $0.30 spent
    # against a $0.20 ceiling leaves nothing, so the trial is skipped before it runs.
    tuner = _tuner(lab, mock=False, baseline=1.0, stop_at=0.20)
    tuner.spent_gateway = 0.30
    score = tuner.run_once(RunConfig(instruction="go", label="auth"))
    assert score == Score(proven=0)
    assert ran == []  # budget guard stopped it before running
    assert tuner.trials[0].skipped is True


def test_run_once_counts_gateway_spend_not_the_meter(monkeypatch: pytest.MonkeyPatch) -> None:
    # Cost and the budget guard come from the gateway's per-run figure, so a cheap live trial is
    # recorded at its real cost and accumulates — the lagging account meter is never consulted.
    lab = _FakeLab([Challenge("a", "Alpha")])
    monkeypatch.setattr(tune, "run_dspy", lambda *_a, **_k: 0)
    monkeypatch.setattr(tune, "newest_run", lambda _f, _a: Path("run"))
    monkeypatch.setattr(tune, "parse_run", lambda _p: {"gateway_spend": 0.004, "key_spend": 0.0})
    reads: list[str] = []
    monkeypatch.setattr(tune, "key_spent", lambda _k: reads.append("read") or 0.0)
    tuner = _tuner(lab, mock=False, baseline=1.0, stop_at=0.20)
    score = tuner.run_once(RunConfig(instruction="go", label="base"))
    assert score.cost_usd == 0.004
    assert tuner.spent_gateway == 0.004
    assert reads == []  # the lagging key meter was never consulted for the trial


def test_run_once_credits_only_beyond_the_catalog_floor(monkeypatch: pytest.MonkeyPatch) -> None:
    # The target marks three solved; two are the known catalog floor, so "beyond-catalog" credits
    # only the one the model's own choice added.
    lab = _FakeLab([Challenge("a", "Alpha"), Challenge("b", "Bravo"), Challenge("c", "Charlie")])
    monkeypatch.setattr(tune, "run_dspy", lambda *_a, **_k: 0)
    monkeypatch.setattr(tune, "newest_run", lambda _f, _a: Path("run"))
    monkeypatch.setattr(tune, "parse_run", lambda _p: {"leads": 0, "gateway_spend": 0.0})
    tuner = _tuner(lab)
    tuner.credit = "beyond-catalog"
    tuner.floor_keys = frozenset({"a", "b"})
    score = tuner.run_once(RunConfig(instruction="go", label="base"))
    assert score.proven == 1  # only "c" is past the floor


def test_run_once_hands_feedback_to_a_reflective_optimizer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The run's landed/missed and reflected proposal reach an optimizer that accepts feedback.
    (tmp_path / DSPY_FINDINGS).write_text(
        '{"landed": ["doc"], "missed": ["sqli"], "proposed_instruction": "try auth next"}',
        encoding="utf-8",
    )
    lab = _FakeLab([Challenge("a", "Alpha")])
    monkeypatch.setattr(tune, "run_dspy", lambda *_a, **_k: 0)
    monkeypatch.setattr(tune, "newest_run", lambda _f, _a: tmp_path)
    monkeypatch.setattr(tune, "parse_run", lambda _p: {"leads": 0, "gateway_spend": 0.0})
    seen: list[Feedback] = []
    optimizer = ReflectiveOptimizer("base")
    monkeypatch.setattr(optimizer, "observe", lambda _c, fb: seen.append(fb))
    tuner = _tuner(lab)
    tuner.optimizer = optimizer
    tuner.run_once(RunConfig(instruction="go", label="base"))
    assert len(seen) == 1
    assert seen[0].landed == ("doc",) and seen[0].missed == ("sqli",)
    assert seen[0].proposed == "try auth next"


def test_render_report_shows_before_after_and_rows() -> None:
    trials = [
        tune.Trial("base", 10, 12, 0.0),
        tune.Trial("auth", 14, 15, 0.0002),
        tune.Trial("files", 0, 0, 0.0, skipped=True),
    ]
    best = (RunConfig(instruction="auth strategy", label="auth"), Score(14, 15, 0.0002))
    report = tune.render_report(base_proven=10, best=best, trials=trials, spent=0.0002)
    assert "proven before (base): 10" in report
    assert "proven after (best): 14" in report
    assert "auth strategy" in report
    assert "| 3 | files (skipped) | 0 | 0 |" in report
    assert "Total measured model cost: $0.0002" in report


def _findings(run_dir: Path, payload: dict[str, object]) -> None:
    (run_dir / DSPY_FINDINGS).write_text(json.dumps(payload), encoding="utf-8")


def test_model_worked_reads_the_runs_own_record() -> None:
    assert tune.model_worked(None) is True  # nothing to read: take the run at face value


def test_model_worked_distinguishes_a_failed_step_from_a_mock(tmp_path: Path) -> None:
    good, failed, mock, old = (tmp_path / n for n in ("good", "failed", "mock", "old"))
    for d in (good, failed, mock, old):
        d.mkdir()
    _findings(good, {"model": {"attempted": True, "ok": True, "error": None}})
    _findings(failed, {"model": {"attempted": True, "ok": False, "error": "empty response"}})
    _findings(mock, {"model": {"attempted": False, "ok": False, "error": None}})
    _findings(old, {"findings": []})  # a run logged before the record existed
    assert tune.model_worked(good) is True
    assert tune.model_worked(failed) is False
    assert tune.model_worked(mock) is True  # no model was meant to answer
    assert tune.model_worked(old) is True


def test_per_family_counts_landed_attacks_per_family() -> None:
    per = dict(
        tune.per_family(
            {
                "attacks": [
                    {"method": "GET", "path": "/rest/products/search?q=%27", "status": 500},
                    {"method": "GET", "path": "/rest/products/search?q=x", "status": 200},
                    {"method": "GET", "path": "/ftp/a.bak%00.md", "status": 403},  # refused
                    {"method": "GET", "path": "relative", "status": 200},  # not a target path
                ]
            }
        )
    )
    assert per == {"search-injection": 2.0, "ftp-backup": 0.0}
    assert tune.per_family({}) == ()


def test_feedback_carries_per_family_scores_for_the_frontier(tmp_path: Path) -> None:
    _findings(
        tmp_path,
        {
            "landed": ["doc"],
            "missed": ["sqli"],
            "attacks": [{"method": "GET", "path": "/metrics", "status": 200}],
        },
    )
    feedback = tune.read_feedback(tmp_path, Score(proven=1))
    assert feedback.per_instance == (("metrics", 1.0),)


def test_run_once_does_not_count_a_failed_model_step_as_a_measurement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _findings(tmp_path, {"model": {"attempted": True, "ok": False, "error": "empty response"}})
    lab = _FakeLab([Challenge("a", "Alpha"), Challenge("b", "Beta")])
    monkeypatch.setattr(tune, "run_dspy", lambda *_a, **_k: 0)
    monkeypatch.setattr(tune, "newest_run", lambda _f, _a: tmp_path)
    monkeypatch.setattr(tune, "parse_run", lambda _p: {"leads": 8, "gateway_spend": 0.002})
    tuner = _tuner(lab)
    score = tuner.run_once(RunConfig(instruction="go", label="base"))
    # The catalog still solved two, and the money was still spent — but neither is a reading of
    # the instruction, so the score is marked invalid and the row is flagged.
    assert score.proven == 2
    assert score.valid is False
    assert tuner.trials[-1].degraded is True
    assert tuner.spent_gateway == 0.002


def test_degraded_rows_are_reported_but_kept_out_of_the_variant_means() -> None:
    trials = [
        tune.Trial("base", 10, 12, 0.001),
        tune.Trial("base", 4, 8, 0.0005, degraded=True),
        tune.Trial("auth", 14, 15, 0.002),
        tune.Trial("auth", 16, 15, 0.002),
    ]
    assert tune._by_candidate(trials) == [("base", 1, 10.0), ("auth", 2, 15.0)]
    assert tune._base_mean(trials) == 10.0  # not (10 + 4) / 2
    best = (RunConfig(instruction="auth strategy", label="auth"), Score(15, 15, 0.004))
    report = tune.render_report(base_proven=10.0, best=best, trials=trials, spent=0.0055)
    assert "| 2 | base (model failed, not counted) | 4 | 8 |" in report
    assert "- base: 10.0 over 1 run(s)" in report
    assert "- auth: 15.0 over 2 run(s)" in report


def test_mine_demos_reports_when_there_is_nothing_logged_yet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tune, "RUNS_DIR", tmp_path)
    demos, note = tune.mine_demos([])
    assert demos == ""
    assert "no logged attack traces" in note


def test_mine_demos_builds_the_split_from_logged_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("20261226-010000-dspy-aaaa", "20261226-020000-dspy-bbbb"):
        run = tmp_path / name
        run.mkdir()
        _findings(
            run,
            {
                "attacks": [
                    {"method": "GET", "path": "/metrics", "status": 200},
                    {"method": "GET", "path": "/ftp/a.bak%2500.md", "status": 200},
                    {"method": "GET", "path": "/ftp/a.bak%00.md", "status": 403},
                ]
            },
        )
    monkeypatch.setattr(tune, "RUNS_DIR", tmp_path)
    demos, note = tune.mine_demos(["ftp-backup"])
    payload = json.loads(demos)
    assert [d["path"] for d in payload["proven"]] == ["/metrics"]  # the ftp family is held out
    assert payload["rejected"] == []  # the only never-landing attack is held out too
    assert payload["holdout_families"] == ["ftp-backup"]
    assert "held out: 2 (ftp-backup)" in note


def test_run_dspy_forwards_the_demos_to_the_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, dict[str, str]] = {}

    def fake_run(command: list[str], **kwargs: Any) -> Any:  # noqa: ARG001
        seen["env"] = kwargs["env"]
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    tune.run_dspy(
        "scope.json", "http://t", "m", "go", mock=True, max_budget=None, demos='{"proven":[]}'
    )
    assert seen["env"]["DSPY_DEMOS"] == '{"proven":[]}'
    assert seen["env"]["DSPY_INSTRUCTION"] == "go"
