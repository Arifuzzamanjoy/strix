"""Optimizer seam: the shared score, the textual-gradient hill climb, and the drive loop.

These exercise the seam with pure functions, so they run without a model or network.
"""

from __future__ import annotations

import pytest

from harness.optimize import Optimizer, RunConfig, Score, TextualOptimizer, optimize


def test_score_value_applies_the_cost_penalty() -> None:
    assert Score(proven=3).value() == 3
    assert Score(proven=3, cost_usd=2.0).value(cost_penalty=0.5) == 2.0


def test_textual_optimizer_is_an_optimizer() -> None:
    assert isinstance(TextualOptimizer("base"), Optimizer)


def test_propose_walks_base_then_each_refinement() -> None:
    opt = TextualOptimizer("find flaws", ["try auth bypass", "try injection"])
    first = opt.propose([])
    assert first == RunConfig(instruction="find flaws", label="base")

    opt.update(first, Score(proven=0))
    second = opt.propose([Score(proven=0)])
    assert second.label == "try auth bypass"
    assert second.instruction.endswith("Also: try auth bypass")

    opt.update(second, Score(proven=2))
    third = opt.propose([Score(proven=0), Score(proven=2)])
    assert third.instruction.endswith("Also: try injection")


def test_propose_exploits_the_best_variant_once_refinements_are_exhausted() -> None:
    opt = TextualOptimizer("base", ["a", "b"])
    runs = [Score(proven=1), Score(proven=5), Score(proven=2)]  # best is the "a" variant
    for score in runs:
        opt.update(opt.propose([]), score)
    # All refinements tried; the next proposal is the highest-scoring config seen.
    exploit = opt.propose([])
    assert exploit.label == "a"
    best = opt.best()
    assert best is not None
    assert best[1].proven == 5


def test_best_is_none_before_any_run() -> None:
    assert TextualOptimizer("base").best() is None


def test_cost_penalty_changes_which_variant_wins() -> None:
    cheap_opt = TextualOptimizer("base", ["x"], cost_penalty=0.0)
    dear_opt = TextualOptimizer("base", ["x"], cost_penalty=1.0)
    # Variant that proves more but costs more, vs. a cheaper lesser one.
    for opt in (cheap_opt, dear_opt):
        opt.update(RunConfig("base", "base"), Score(proven=2, cost_usd=0.0))
        opt.update(RunConfig("base+x", "x"), Score(proven=3, cost_usd=5.0))
    assert cheap_opt.best()[1].proven == 3  # type: ignore[index]
    assert dear_opt.best()[1].proven == 2  # type: ignore[index]  penalty beats the extra flaw


def test_optimize_drives_the_loop_and_returns_the_best() -> None:
    opt = TextualOptimizer("scan", ["deeper", "wider"])
    # Score each variant by a lookup on its label, so the loop is deterministic.
    scores = {"base": 1, "deeper": 4, "wider": 2}

    def run_once(config: RunConfig) -> Score:
        return Score(proven=scores[config.label])

    config, score = optimize(opt, run_once, steps=3)
    assert config.label == "deeper"
    assert score.proven == 4


def test_optimize_respects_the_optimizers_cost_penalty() -> None:
    # The dearer variant proves one more flaw but costs enough that the penalty outweighs it,
    # so the driver must return the cheaper base variant, not the raw-highest score.
    opt = TextualOptimizer("base", ["x"], cost_penalty=1.0)
    scores = {"base": Score(proven=2, cost_usd=0.0), "x": Score(proven=3, cost_usd=5.0)}
    config, score = optimize(opt, lambda c: scores[c.label], steps=2)
    assert config.label == "base"
    assert score.proven == 2


def test_optimize_rejects_a_nonpositive_step_count() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        optimize(TextualOptimizer("base"), lambda _c: Score(proven=0), steps=0)
