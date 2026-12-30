"""Optimizer seam: the shared score, the textual-gradient hill climb, and the drive loop.

These exercise the seam with pure functions, so they run without a model or network.
"""

from __future__ import annotations

import pytest

from harness.optimize import (
    Candidate,
    Feedback,
    Optimizer,
    ReflectiveOptimizer,
    RunConfig,
    Score,
    TextualOptimizer,
    choose_best,
    dspy_proposer,
    holdout_value,
    lower_bound,
    mean_score,
    offline_proposer,
    optimize,
    pareto_frontier,
    within_breadth,
)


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


def test_mean_score_means_proven_and_sums_cost() -> None:
    # Repeats are averaged for the proven/leads signal, but cost is summed: a candidate is
    # charged for everything it spent across its repeats, not a per-run figure.
    mean = mean_score([Score(proven=10, cost_usd=0.01), Score(proven=12, cost_usd=0.02)])
    assert mean.proven == 11.0
    assert mean.cost_usd == pytest.approx(0.03)
    # No repeats at all is no measurement, so it aggregates to an invalid zero.
    assert mean_score([]) == Score(proven=0.0, valid=False)


def test_optimize_ranks_on_the_repeat_mean_not_one_noisy_run() -> None:
    # "wide" scores 20 once then 0 once (mean 10); "steady" scores 9 twice (mean 9). Ranking on
    # a single run would crown the noisy "wide"; ranking on the mean keeps "steady" if it is
    # really better. Here the mean picks "wide" (10 > 9), proving the mean — not a lucky draw.
    opt = TextualOptimizer("scan", ["wide", "steady"])
    draws = {"wide": [20, 0], "steady": [9, 9]}
    pulls = {"base": iter([5, 5]), "wide": iter(draws["wide"]), "steady": iter(draws["steady"])}

    def run_once(config: RunConfig) -> Score:
        return Score(proven=next(pulls[config.label]))

    config, score = optimize(opt, run_once, steps=3, repeats=2)
    assert config.label == "wide"
    assert score.proven == 10.0  # the mean, not the 20 spike


def test_optimize_rejects_nonpositive_repeats() -> None:
    with pytest.raises(ValueError, match="repeats must be at least 1"):
        optimize(TextualOptimizer("base"), lambda _c: Score(proven=0), steps=1, repeats=0)


def test_offline_proposer_targets_the_most_missed_category() -> None:
    # It composes the next instruction from what the target rejected, with no model call.
    feedback = [
        Feedback(Score(proven=1), missed=("SQL injection: schema", "SQL injection: creds")),
    ]
    config = offline_proposer("base", feedback, used=[])
    assert "injection" in config.instruction.lower()
    assert config.instruction.startswith("base")


def test_offline_proposer_skips_already_tried_hints() -> None:
    feedback = [Feedback(Score(proven=1), missed=("login bypass (admin)",))]
    auth = offline_proposer("base", feedback, used=[])
    # Marking that hint tried pushes the proposer to a different, untried category.
    other = offline_proposer("base", feedback, used=[auth.label])
    assert other.label != auth.label


def test_dspy_proposer_prefers_the_models_reflected_instruction() -> None:
    feedback = [
        Feedback(Score(proven=10), proposed="go after the coupon endpoint next"),
        Feedback(Score(proven=3), proposed="look at robots.txt"),
    ]
    config = dspy_proposer("base", feedback, used=[])
    # It takes the proposal from the best-scoring run, not just the latest.
    assert config.instruction == "go after the coupon endpoint next"


def test_dspy_proposer_falls_back_to_offline_without_a_reflection() -> None:
    feedback = [Feedback(Score(proven=2), missed=("exposed metrics",))]
    config = dspy_proposer("base", feedback, used=[])
    assert "metrics" in config.instruction.lower()  # offline hint, no model proposal present


def test_reflective_optimizer_is_an_optimizer_and_walks_base_then_variants() -> None:
    opt = ReflectiveOptimizer("find flaws", max_variants=2)
    assert isinstance(opt, Optimizer)
    first = opt.propose([])
    assert first == RunConfig(instruction="find flaws", label="base")
    opt.observe(first, Feedback(Score(proven=1), missed=("login bypass",)))
    opt.update(first, Score(proven=1))
    second = opt.propose([Score(proven=1)])
    assert second.label != "base"  # a variant proposed from the feedback
    assert "find flaws" in second.instruction


def test_reflective_optimizer_exploits_best_after_the_variant_budget() -> None:
    opt = ReflectiveOptimizer("base", max_variants=1)
    opt.update(RunConfig("base", "base"), Score(proven=2))
    opt.update(RunConfig("base+hint", "hint"), Score(proven=5))
    # Variant budget (1) spent after two results: the next proposal is the best seen.
    assert opt.propose([]).label == "hint"
    best = opt.best()
    assert best is not None and best[1].proven == 5


def test_mean_score_drops_repeats_whose_model_step_failed_but_keeps_their_cost() -> None:
    # The failed repeat still reported the catalog floor (4) and still cost money.
    mean = mean_score(
        [
            Score(proven=6, leads=10, cost_usd=0.01),
            Score(proven=4, leads=8, cost_usd=0.002, valid=False),
            Score(proven=8, leads=12, cost_usd=0.01),
        ]
    )
    assert mean.proven == 7.0  # (6 + 8) / 2, not (6 + 4 + 8) / 3
    assert mean.leads == 11.0
    assert mean.cost_usd == pytest.approx(0.022)  # every dollar counted
    assert mean.valid is True


def test_mean_score_of_all_failed_repeats_is_not_a_measurement() -> None:
    mean = mean_score(
        [
            Score(proven=4, cost_usd=0.002, valid=False),
            Score(proven=4, cost_usd=0.003, valid=False),
        ]
    )
    assert mean.valid is False
    assert mean.proven == 0.0  # not the flattering catalog floor
    assert mean.cost_usd == pytest.approx(0.005)


def test_pareto_frontier_keeps_a_candidate_that_alone_cracks_one_family() -> None:
    frontier = pareto_frontier(
        {
            "base": {"search-injection": 3.0, "ftp-backup": 0.0},
            "wide": {"search-injection": 4.0, "ftp-backup": 0.0},
            "narrow": {"search-injection": 1.0, "ftp-backup": 2.0},  # worse mean, unique win
        }
    )
    assert frontier == {"wide", "narrow"}
    assert "base" not in frontier


def test_pareto_frontier_ignores_families_nobody_solved() -> None:
    # A family every candidate scored 0 on says nothing, so it must not admit everyone.
    assert pareto_frontier({"a": {"dead": 0.0}, "b": {"dead": 0.0}}) == set()
    assert pareto_frontier({}) == set()


def test_reflective_optimizer_best_prefers_the_frontier_over_the_higher_average() -> None:
    opt = ReflectiveOptimizer("base", max_variants=2)
    base = RunConfig("base", "base")
    narrow = RunConfig("base+ftp", "narrow")
    opt.observe(base, Feedback(Score(proven=4), per_instance=(("search", 4.0), ("ftp", 0.0))))
    opt.update(base, Score(proven=4))
    opt.observe(narrow, Feedback(Score(proven=3), per_instance=(("search", 1.0), ("ftp", 2.0))))
    opt.update(narrow, Score(proven=3))
    assert opt.frontier() == {"base", "narrow"}
    # Both are on the frontier, so the higher score wins among them.
    best = opt.best()
    assert best is not None and best[0].label == "base"

    # A third candidate with the best average but no unique family is off the frontier.
    flat = RunConfig("base+all", "flat")
    opt.observe(flat, Feedback(Score(proven=5), per_instance=(("search", 3.0), ("ftp", 1.0))))
    opt.update(flat, Score(proven=5))
    assert "flat" not in opt.frontier()
    best = opt.best()
    assert best is not None and best[0].label == "base"  # still the frontier's best


def test_reflective_optimizer_best_falls_back_to_plain_best_without_per_instance_data() -> None:
    opt = ReflectiveOptimizer("base")
    opt.update(RunConfig("base", "base"), Score(proven=2))
    opt.update(RunConfig("base+hint", "hint"), Score(proven=5))
    assert opt.frontier() == set()
    best = opt.best()
    assert best is not None and best[0].label == "hint"


def test_mean_score_averages_wasted_requests_over_valid_repeats_only() -> None:
    mean = mean_score(
        [
            Score(proven=3, cost_usd=0.001, attempts=8, wasted=4),
            Score(proven=4, cost_usd=0.002, attempts=8, wasted=0),
            # A failed model step made no requests at all; counting it would halve the waste rate.
            Score(proven=3, cost_usd=0.001, attempts=0, wasted=0, valid=False),
        ]
    )
    assert mean.attempts == 8.0
    assert mean.wasted == 2.0
    assert mean.proven == 3.5


# --- selection: a win has to be bigger than its own noise -------------------------------------


def test_lower_bound_ranks_a_steady_candidate_over_a_lucky_one() -> None:
    """The real case: 3/5/6 won the tuner on the mean and then measured below the base.

    Its three repeats average 4.67, better than a flat 4/4/4, but the spread says the win was
    never established. The lower bound reverses the order, which is the ranking that held up
    when the winner was re-measured over twenty runs.
    """
    lucky = [Score(proven=3), Score(proven=5), Score(proven=6)]
    steady = [Score(proven=4), Score(proven=4), Score(proven=4)]
    assert mean_score(lucky).proven > mean_score(steady).proven
    assert lower_bound(lucky) < lower_bound(steady)
    assert lower_bound(steady) == 4.0  # no spread, so nothing is held back


def test_lower_bound_falls_back_to_the_mean_without_a_spread() -> None:
    assert lower_bound([Score(proven=5)]) == 5.0
    assert lower_bound([]) == float("-inf")
    # A repeat that measured the fallback is not evidence about the instruction.
    assert lower_bound([Score(proven=9, valid=False)]) == float("-inf")


def test_holdout_value_ranks_on_the_second_half_of_the_repeats() -> None:
    scores = [Score(proven=9), Score(proven=9), Score(proven=1), Score(proven=3)]
    assert holdout_value(scores) == 2.0  # the half the optimizer was not shown
    assert mean_score(scores).proven == 5.5


def test_optimize_shows_a_holdout_optimizer_only_the_first_half() -> None:
    """A held-out split is only a split if the optimizer never sees the runs it is ranked on."""
    seen: list[float] = []

    class Recording:
        def propose(self, history: object) -> RunConfig:  # noqa: ARG002
            return RunConfig("one", "one")

        def update(self, config: RunConfig, score: Score) -> None:  # noqa: ARG002
            seen.append(score.proven)

    values = iter([8.0, 8.0, 2.0, 2.0])
    config, score = optimize(
        Recording(), lambda _c: Score(proven=next(values)), 1, repeats=4, select="holdout"
    )
    assert seen == [8.0]  # the mean of the first half only
    assert config.label == "one"
    assert score.proven == 5.0  # the reported score is still the whole sample


def test_optimize_rejects_an_unknown_selection_rule() -> None:
    with pytest.raises(ValueError, match="unknown selection rule"):
        optimize(TextualOptimizer("base", ["a"]), lambda _c: Score(proven=1), 1, select="vibes")


def test_choose_best_defers_to_the_optimizer_on_the_mean_rule() -> None:
    """The default rule must keep the behaviour the loop has always had."""
    candidates = [
        Candidate(RunConfig("a", "a"), (Score(proven=1),)),
        Candidate(RunConfig("b", "b"), (Score(proven=9),)),
    ]
    picked = (RunConfig("a", "a"), Score(proven=1))
    assert choose_best(candidates, select="mean", optimizer_best=picked) == picked
    # With no optimizer best it is the highest mean.
    config, _ = choose_best(candidates, select="mean")
    assert config.label == "b"


def test_choose_best_on_the_lower_bound_ignores_the_optimizers_own_ranking() -> None:
    """The optimizer ranks on its aggregate, which is what this rule exists to correct."""
    lucky = Candidate(RunConfig("l", "lucky"), (Score(proven=3), Score(proven=5), Score(proven=6)))
    steady = Candidate(RunConfig("s", "steady"), (Score(proven=4),) * 3)
    config, score = choose_best(
        [lucky, steady], select="lower-bound", optimizer_best=(lucky.config, Score(proven=4.67))
    )
    assert config.label == "steady"
    assert score.proven == 4.0


# --- the narrowing guard ----------------------------------------------------------------------


def test_within_breadth_drops_a_candidate_narrower_than_the_base() -> None:
    base = Candidate(RunConfig("b", "base"), (Score(proven=3),))
    narrow = Candidate(RunConfig("n", "narrow"), (Score(proven=5),))
    coverage = {"base": 4.0, "narrow": 1.0}
    assert [c.config.label for c in within_breadth([base, narrow], coverage)] == ["base"]


def test_within_breadth_keeps_everything_when_nothing_clears_the_floor() -> None:
    """A floor that excludes every candidate would leave nothing to choose from."""
    one = Candidate(RunConfig("a", "a"), (Score(proven=1),))
    two = Candidate(RunConfig("b", "b"), (Score(proven=2),))
    kept = within_breadth([one, two], {"base": 9.0, "a": 1.0, "b": 2.0})
    assert [c.config.label for c in kept] == ["a", "b"]


def test_within_breadth_is_inert_without_a_base_measurement() -> None:
    one = Candidate(RunConfig("a", "a"), (Score(proven=1),))
    assert within_breadth([one], {"a": 1.0}) == [one]


def test_the_breadth_floor_refuses_to_crown_a_narrowing_winner() -> None:
    """The instruction this tuner first settled on narrowed onto one surface and lost a third
    of the crafted exploits the base instruction found."""
    base = Candidate(RunConfig("b", "base"), (Score(proven=3),) * 3)
    narrow = Candidate(RunConfig("n", "narrow"), (Score(proven=5),) * 3)
    coverage = {"base": 5.0, "narrow": 2.0}
    config, _ = choose_best([base, narrow], select="lower-bound", coverage=coverage)
    assert config.label == "base"
    # Without the floor the narrow candidate wins on score alone.
    config, _ = choose_best([base, narrow], select="lower-bound")
    assert config.label == "narrow"


def test_reflective_optimizer_reports_coverage_per_candidate() -> None:
    opt = ReflectiveOptimizer("base")
    opt.observe(
        RunConfig("base", "base"),
        Feedback(score=Score(proven=3), per_instance=(("auth", 2.0), ("files", 1.0))),
    )
    opt.observe(
        RunConfig("narrow", "narrow"),
        Feedback(score=Score(proven=4), per_instance=(("auth", 3.0), ("files", 0.0))),
    )
    assert opt.coverage() == {"base": 2.0, "narrow": 1.0}


def test_coverage_discounts_generic_browsing_families() -> None:
    """A real flaw surface counts fully; ``other-*`` browsing families count a fraction."""
    opt = ReflectiveOptimizer("base")
    opt.observe(
        RunConfig("x", "broad-but-shallow"),
        Feedback(
            score=Score(proven=2),
            per_instance=(("metrics", 1.0), ("other-get", 3.0), ("other-browse", 2.0)),
        ),
    )
    # One recognised family (1.0) plus two generic ones (0.25 each) = 1.5, not a raw 3.0.
    assert opt.coverage() == {"broad-but-shallow": 1.5}


def test_the_floor_keeps_a_candidate_that_trades_browsing_for_a_real_flaw() -> None:
    """The case this run hit: base padded its breadth with generic page hits.

    Base reached three recognised families and two ``other-*`` browsing ones; a stronger
    candidate reached four recognised families and no browsing. On a raw family count base
    (5) out-covers the candidate (4) and the floor would wrongly drop it. Weighted, base is
    3 + 2*0.25 = 3.5 and the candidate is 4.0, so it clears the floor and its higher score wins.
    """
    opt = ReflectiveOptimizer("base")
    opt.observe(
        RunConfig("base", "base"),
        Feedback(
            score=Score(proven=2),
            per_instance=(
                ("ftp-backup", 1.0),
                ("ftp-listing", 1.0),
                ("search-injection", 1.0),
                ("other-get", 2.0),
                ("other-browse", 1.0),
            ),
        ),
    )
    opt.observe(
        RunConfig("prioritize", "prioritize"),
        Feedback(
            score=Score(proven=4),
            per_instance=(
                ("ftp-backup", 1.0),
                ("ftp-listing", 1.0),
                ("search-injection", 1.0),
                ("metrics", 1.0),
            ),
        ),
    )
    coverage = opt.coverage()
    assert coverage == {"base": 3.5, "prioritize": 4.0}
    base = Candidate(RunConfig("base", "base"), (Score(proven=2),))
    prioritize = Candidate(RunConfig("prioritize", "prioritize"), (Score(proven=4),))
    config, _ = choose_best([base, prioritize], select="lower-bound", coverage=coverage)
    assert config.label == "prioritize"


# --- proposals grounded in what was measured ----------------------------------------------------


def test_the_proposer_takes_the_best_candidates_proposal_not_the_luckiest_runs() -> None:
    """One lucky run's proposal became the instruction the tuner settled on."""
    feedback = [
        # One run of 9 and two of 1: the best single run in the whole set, the worse candidate.
        Feedback(score=Score(proven=9), label="lucky", proposed="Narrow to auth", landed=("a",)),
        Feedback(score=Score(proven=1), label="lucky", proposed="Narrow to auth", landed=("a",)),
        Feedback(score=Score(proven=1), label="lucky", proposed="Narrow to auth", landed=("a",)),
        Feedback(
            score=Score(proven=4), label="broad", proposed="Keep probing widely", landed=("b",)
        ),
        Feedback(
            score=Score(proven=4), label="broad", proposed="Keep probing widely", landed=("b",)
        ),
        Feedback(
            score=Score(proven=4), label="broad", proposed="Keep probing widely", landed=("b",)
        ),
    ]
    config = dspy_proposer("base", feedback, used=[])
    assert config.instruction == "Keep probing widely"


def test_the_proposer_ignores_a_proposal_from_a_run_that_landed_nothing() -> None:
    """A run the target acted on in no way has no evidence behind its next-strategy guess."""
    feedback = [
        Feedback(score=Score(proven=9), label="blind", proposed="Hunch with no evidence"),
        Feedback(score=Score(proven=2), label="seen", proposed="Grounded next step", landed=("x",)),
    ]
    assert dspy_proposer("base", feedback, used=[]).instruction == "Grounded next step"
