"""Optimizer bench loop (harness.tune): scoring, trial wiring, budget guard, report."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from harness import tune
from harness.lab import Challenge
from harness.optimize import RunConfig, Score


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
    # Live, baseline 1.0, already spent to 1.30, ceiling 0.20 -> no budget left.
    monkeypatch.setattr(tune, "key_spent", lambda _k: 1.30)
    tuner = _tuner(lab, mock=False, baseline=1.0, stop_at=0.20)
    score = tuner.run_once(RunConfig(instruction="go", label="auth"))
    assert score == Score(proven=0)
    assert ran == []  # budget guard stopped it before running
    assert tuner.trials[0].skipped is True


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
