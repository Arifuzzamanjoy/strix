"""Optimizer bench loop (harness.tune): scoring, trial wiring, budget guard, report."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from harness import lab, tune
from harness.frameworks.dspy_agent import SAVED as DSPY_FINDINGS
from harness.lab import Challenge, JuiceShop, LandedBoard, WebGoat
from harness.optimize import Feedback, ReflectiveOptimizer, RunConfig, Score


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
    assert tune._by_candidate(trials) == [
        ("base", 1, 10.0, 0.0, 0.0),
        ("auth", 2, 15.0, 0.0, 0.0),
    ]
    assert tune._base_mean(trials) == 10.0  # not (10 + 4) / 2
    best = (RunConfig(instruction="auth strategy", label="auth"), Score(15, 15, 0.004))
    report = tune.render_report(base_proven=10.0, best=best, trials=trials, spent=0.0055)
    assert "| 2 | base (model failed, not counted) | 4 | 8 |" in report
    assert "- base: 10.0 proven" in report and "over 1 run(s)" in report
    assert "- auth: 15.0 proven" in report and "over 2 run(s)" in report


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
    snap = tune.mine_demos(["ftp-backup"])
    assert snap is not None
    assert [d["path"] for d in snap.demos["proven"]] == ["/metrics"]  # the ftp family is held out
    assert snap.demos["rejected"] == []  # the only never-landing attack is held out too
    assert snap.demos["holdout_families"] == ["ftp-backup"]
    assert (snap.runs, snap.signatures, snap.train, snap.holdout) == (2, 3, 1, 2)
    # Held out of the demos, but still scored as dead: waste is waste.
    assert ("GET", "/ftp/a.bak%00.md") in snap.dead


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


def test_attempts_and_waste_counts_requests_against_the_frozen_dead_set() -> None:
    dead = {("GET", "/ftp/package.json.bak"), ("GET", "/ftp/encrypt.pyc")}
    data: dict[str, object] = {
        "attacks": [
            {"method": "GET", "path": "/ftp/package.json.bak", "status": 403},
            {"method": "GET", "path": "/ftp/encrypt.pyc", "status": 403},
            {"method": "GET", "path": "/metrics", "status": 200},
            {"method": "GET", "path": "/brand/new", "status": 404},  # refused, but not known dead
            {"method": "GET", "path": "relative", "status": 200},  # not a target path
        ]
    }
    # A 404 on untried ground is exploration; a 403 on a payload the logs settle is waste.
    assert tune.attempts_and_waste(data, dead) == (4, 2)
    assert tune.attempts_and_waste({}, dead) == (0, 0)
    assert tune.attempts_and_waste(data, set()) == (4, 0)


def test_holdout_families_treats_none_as_the_explicit_opt_out() -> None:
    assert tune.holdout_families(["ftp-backup", "metrics"]) == ["ftp-backup", "metrics"]
    assert tune.holdout_families(["none"]) == []
    assert tune.holdout_families([]) == []


def test_demos_without_a_holdout_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    # The guard that stops the demos being this target's answers must not default to off.
    with pytest.raises(SystemExit):
        tune.main(["--demos", "--mock", "--dry-run"])
    assert "--demos needs --holdout" in capsys.readouterr().err


def test_demos_with_holdout_none_is_allowed_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tune, "RUNS_DIR", tmp_path)
    assert tune.main(["--demos", "--holdout", "none", "--mock", "--dry-run"]) == 0
    assert "holdout=none" in capsys.readouterr().out


def test_demo_dataset_freezes_once_and_reuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    runs.mkdir()
    run = runs / "20261226-010000-dspy-aaaa"
    run.mkdir()
    _findings(run, {"attacks": [{"method": "GET", "path": "/metrics", "status": 200}]})
    monkeypatch.setattr(tune, "RUNS_DIR", runs)
    frozen = tmp_path / "demos.json"

    first = tune.demo_dataset([], frozen)
    assert first is not None and frozen.exists()
    assert first.signatures == 1

    # A later arm runs against a directory that has grown — and must still get the first
    # dataset, or the two arms were never comparable.
    grown = runs / "20261226-020000-dspy-bbbb"
    grown.mkdir()
    _findings(grown, {"attacks": [{"method": "GET", "path": "/brand/new", "status": 200}]})
    second = tune.demo_dataset([], frozen)
    assert second is not None
    assert second.signatures == 1  # not 2
    assert second.demos == first.demos
    assert second.mined_at == first.mined_at

    # Without a file, the same call sees the grown directory instead.
    unfrozen = tune.demo_dataset([], None)
    assert unfrozen is not None and unfrozen.signatures == 2


def test_demo_dataset_without_logs_runs_without_demos(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tune, "RUNS_DIR", tmp_path)
    assert tune.demo_dataset(["ftp-backup"], None) is None
    assert tune.mine_demos([]) is None


def test_run_once_scores_wasted_requests_against_the_frozen_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _findings(
        tmp_path,
        {
            "model": {"attempted": True, "ok": True, "error": None},
            "attacks": [
                {"method": "GET", "path": "/ftp/package.json.bak", "status": 403},
                {"method": "GET", "path": "/metrics", "status": 200},
            ],
        },
    )
    lab = _FakeLab([Challenge("a", "Alpha")])
    monkeypatch.setattr(tune, "run_dspy", lambda *_a, **_k: 0)
    monkeypatch.setattr(tune, "newest_run", lambda _f, _a: tmp_path)
    monkeypatch.setattr(tune, "parse_run", lambda _p: {"leads": 2, "gateway_spend": 0.001})
    tuner = _tuner(lab)
    tuner.dead = frozenset({("GET", "/ftp/package.json.bak")})
    score = tuner.run_once(RunConfig(instruction="go", label="base"))
    assert (score.attempts, score.wasted) == (2, 1)
    assert (tuner.trials[-1].attempts, tuner.trials[-1].wasted) == (2, 1)


def test_report_shows_wasted_requests_per_trial_and_per_variant() -> None:
    trials = [
        tune.Trial("base", 3, 8, 0.001, attempts=8, wasted=4),
        tune.Trial("base", 3, 8, 0.001, attempts=8, wasted=4),
        tune.Trial("demos", 4, 11, 0.002, attempts=8, wasted=0),
        tune.Trial("demos", 4, 11, 0.002, attempts=8, wasted=0),
        tune.Trial("gone", 0, 0, 0.0, skipped=True),
    ]
    best = (RunConfig(instruction="with demos", label="demos"), Score(4, 11, 0.004))
    report = tune.render_report(base_proven=3.0, best=best, trials=trials, spent=0.006)
    assert "| Wasted requests |" in report
    assert "| 1 | base | 3 | 8 | 4/8 |" in report
    assert "| 3 | demos | 4 | 11 | 0/8 |" in report
    assert "| 5 | gone (skipped) | 0 | 0 | — |" in report  # no requests, so no rate
    assert "- base: 3.0 proven, 4.0/8.0 wasted over 2 run(s)" in report
    assert "- demos: 4.0 proven, 0.0/8.0 wasted over 2 run(s)" in report


def test_base_instruction_defaults_and_reads_a_file(tmp_path: Path) -> None:
    # No file: the built-in default, so an ordinary run is unchanged.
    assert tune.base_instruction(None) == tune.DEFAULT_BASE
    # A file: its stripped contents, which is how an off-target-trained instruction is carried
    # to the held-out target.
    path = tmp_path / "trained.txt"
    path.write_text("  probe for injection and auth bypass first  \n", encoding="utf-8")
    assert tune.base_instruction(path) == "probe for injection and auth bypass first"


def test_base_instruction_rejects_empty_or_missing(tmp_path: Path) -> None:
    empty = tmp_path / "empty.txt"
    empty.write_text("   \n", encoding="utf-8")
    with pytest.raises(tune.ScopeError, match="empty"):
        tune.base_instruction(empty)
    with pytest.raises(tune.ScopeError, match="cannot read"):
        tune.base_instruction(tmp_path / "missing.txt")


def test_build_optimizer_starts_from_the_given_base() -> None:
    args = SimpleNamespace(optimizer="textual", cost_penalty=0.0)
    opt = tune.build_optimizer(args, ["refine A"], base="TRAINED BASE")
    first = opt.propose([])  # step 0 is always the base instruction itself
    assert first.instruction == "TRAINED BASE"
    reflective = tune.build_optimizer(
        SimpleNamespace(optimizer="reflective", cost_penalty=0.0), ["x"], base="TRAINED BASE"
    )
    assert reflective.propose([]).instruction == "TRAINED BASE"


def test_select_board_picks_the_right_scoreboard() -> None:
    assert isinstance(tune.select_board("challenges"), JuiceShop)
    assert isinstance(tune.select_board("webgoat"), WebGoat)
    assert isinstance(tune.select_board("landed"), LandedBoard)


def test_the_board_keeps_the_lab_defaults_when_nothing_is_asked_for() -> None:
    """A run that passes none of the three must behave exactly as it did before they existed."""
    shop = tune.select_board("challenges")
    assert isinstance(shop, JuiceShop)
    assert (shop.port, shop.bind, shop.host) == (
        lab.DEFAULT_PORT,
        lab.DEFAULT_HOST,
        lab.DEFAULT_HOST,
    )


def test_the_board_takes_the_port_and_addresses_it_is_given() -> None:
    """Docker Desktop cannot publish on the bridge gateway, so the lab must take loopback."""
    shop = tune.select_board("challenges", port=3011, bind="127.0.0.1", host="127.0.0.1")
    assert isinstance(shop, JuiceShop)
    assert (shop.port, shop.bind, shop.host) == (3011, "127.0.0.1", "127.0.0.1")
    assert shop.api() == "http://127.0.0.1:3011"
    # The image stays pinned by digest: where the target is published is not what it is.
    assert shop.image == lab.DEFAULT_IMAGE


def test_the_juice_flags_reach_the_board(monkeypatch: pytest.MonkeyPatch) -> None:
    """The flags are only worth having if tune() hands them to the lab it builds."""
    seen: dict[str, object] = {}

    def fake_select(board: str, **kwargs: object) -> object:
        seen.update({"board": board, **kwargs})
        raise SystemExit(0)  # stop before anything is started

    monkeypatch.setattr(tune, "select_board", fake_select)
    with pytest.raises(SystemExit):
        tune.main(
            [
                "--mock",
                "--juice-port",
                "3011",
                "--juice-bind",
                "127.0.0.1",
                "--juice-host",
                "127.0.0.1",
            ]
        )
    assert seen == {"board": "challenges", "port": 3011, "bind": "127.0.0.1", "host": "127.0.0.1"}


def test_the_juice_flags_default_to_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_select(board: str, **kwargs: object) -> object:
        seen.update({"board": board, **kwargs})
        raise SystemExit(0)

    monkeypatch.setattr(tune, "select_board", fake_select)
    with pytest.raises(SystemExit):
        tune.main(["--mock"])
    assert seen == {"board": "challenges", "port": None, "bind": None, "host": None}


# --- the objective: what a trial is actually scored on -------------------------------------


def _scoring_tuner(**kwargs: object) -> tune.Tuner:
    """A Tuner with only the fields the scoring rules read."""
    settings: dict[str, object] = {
        "scope": "s",
        "target": "t",
        "model": "m",
        "mock": True,
        "lab": JuiceShop(),
        "stop_at": 0.0,
        "scope_cap": 0.0,
        "key": "",
        "baseline": None,
        "min_trial_usd": 0.0,
        "trials": [],
    }
    settings.update(kwargs)
    return tune.Tuner(**settings)  # type: ignore[arg-type]


SOLVED = [
    Challenge("scoreBoardChallenge", "Score Board"),  # solved by visiting a page
    Challenge("exposedMetricsChallenge", "Exposed Metrics"),  # solved by fetching /metrics
    Challenge("loginAdminChallenge", "Login Admin"),  # solved by a crafted exploit
    Challenge("reflectedXssChallenge", "Reflected XSS"),  # solved by a crafted exploit
]


def test_the_default_objective_counts_only_crafted_exploits() -> None:
    """The tuner ranked on every challenge solved, page visits included.

    Those are the ones any run collects whatever it was told to do, so an instruction was
    rewarded for the browsing every candidate does anyway. The benchmark's headline column
    counts crafted exploits, and tuning on one number while reporting the other is how a
    winner that scored 4.67 in the tuner came back at 1.55 against a baseline of 2.90.
    """
    assert _scoring_tuner()._credited(SOLVED) == 2
    assert _scoring_tuner(objective="proven")._credited(SOLVED) == 4


def test_the_objective_and_the_catalog_floor_are_independent() -> None:
    floor = frozenset({"loginAdminChallenge"})
    crafted_beyond = _scoring_tuner(credit="beyond-catalog", floor_keys=floor)
    assert crafted_beyond._credited(SOLVED) == 1  # crafted, less the one inside the floor
    proven_beyond = _scoring_tuner(objective="proven", credit="beyond-catalog", floor_keys=floor)
    assert proven_beyond._credited(SOLVED) == 3  # page visits kept, the floor key dropped


def test_an_objective_of_crafted_scores_a_page_visit_only_run_at_zero() -> None:
    """A run that only browsed proved nothing, and must not be ranked as though it had."""
    visits = [c for c in SOLVED if c.key.startswith(("scoreBoard", "exposedMetrics"))]
    assert _scoring_tuner()._credited(visits) == 0
    assert _scoring_tuner(objective="proven")._credited(visits) == 2


# --- the selection flags reach the driver ----------------------------------------------------


def _driver_kwargs(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> dict[str, object]:
    """Run main() far enough to capture how it drives the optimizer, running nothing."""
    seen: dict[str, object] = {}

    def fake_optimize(_opt: object, _run: object, steps: int, **kwargs: object) -> object:
        seen.update({"steps": steps, **kwargs})
        raise SystemExit(0)

    monkeypatch.setattr(tune, "optimize", fake_optimize)
    monkeypatch.setattr(tune, "select_board", lambda *_a, **_k: JuiceShop())
    monkeypatch.setattr(tune, "key_spent", lambda _k: None)
    with pytest.raises(SystemExit):
        tune.main([*argv, "--mock"])
    return seen


def test_the_tuner_defaults_to_six_repeats_and_a_guarded_selection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Three repeats put a candidate's mean inside its own noise; the defaults now refuse that."""
    seen = _driver_kwargs(monkeypatch, [])
    assert seen["repeats"] == 6
    assert seen["select"] == "lower-bound"
    assert seen["breadth_floor"] is True


def test_the_selection_flags_are_passed_through(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _driver_kwargs(
        monkeypatch, ["--repeats", "4", "--select", "holdout", "--no-breadth-floor"]
    )
    assert seen["repeats"] == 4
    assert seen["select"] == "holdout"
    assert seen["breadth_floor"] is False


def test_the_report_names_the_objective_it_ranked_on() -> None:
    """A report that says "proven" without saying which count is read as the other one."""
    best = (RunConfig("i", "base"), Score(proven=2.0))
    trials = [tune.Trial("base", 2, 3, 0.001)]
    report = tune.render_report(1.0, best, trials, 0.001)
    assert "Scored on crafted exploits per run; winner picked by lower-bound" in report
    other = tune.render_report(1.0, best, trials, 0.001, objective="proven", select="mean")
    assert "Scored on challenges solved per run; winner picked by mean" in other
