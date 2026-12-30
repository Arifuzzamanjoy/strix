"""Optimizer seam: tune a peer framework's instruction across the benchmark repeats.

An optimizer is a distinct kind from a ``Framework`` (see ``ARCHITECTURE.md`` §2.4). It does
not run against the target itself; it wraps a peer adapter and, over the ``repeats`` loop,
proposes the next instruction to try and learns from the score the harness measured. The
objective is the shared, framework-neutral score — proven flaws, with an optional per-dollar
penalty so a tuning run cannot "win" simply by spending more.

``TextualOptimizer`` is a minimal, self-contained textual-gradient optimizer in the spirit of
TextGrad: it starts from a base instruction, tries one candidate refinement per step, and
then settles on whichever variant scored best (a hill climb over textual variants). It needs
no model and no network, so the benchmark can use it without extra spend. A refinement source
backed by the gateway LLM route can be supplied instead to generate refinements from a run's
feedback, and that spend is budget-counted like any other model call.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from harness.traces import family_weight


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    # Produces the next instruction to try, given the base, the feedback so far, and the labels
    # already tried (so it does not repeat one). The reflective optimizer's pluggable seam.
    Proposer = Callable[[str, "Sequence[Feedback]", "Sequence[str]"], "RunConfig"]


@dataclass(frozen=True)
class RunConfig:
    """The knobs an optimizer sets for the next run of the framework it wraps."""

    instruction: str
    label: str = "base"  # a short human tag for the variant, for the scoreboard


@dataclass(frozen=True)
class Score:
    """The shared, framework-neutral result of one run that the optimizer learns from.

    ``proven`` and ``leads`` are integer counts for a single run, but hold the mean across a
    candidate's repeats once aggregated (see ``mean_score``), so they are typed as floats.
    """

    proven: float
    leads: float = 0.0
    cost_usd: float = 0.0
    # Requests the run spent, and how many of those went to payloads the mined dataset already
    # records as dead (see ``harness/traces.py``). Proven barely moves on a saturated target —
    # 3 against 4 — while wasted requests moved 4-of-8 to 0-of-8 on the same comparison, so this
    # is the sensitive half of the measurement and is reported next to the objective.
    attempts: float = 0.0
    wasted: float = 0.0
    # False when the run was not a measurement of the configuration — the model step failed and
    # the agent fell back to its deterministic catalog (or to recon alone). Such a run still
    # reports a proven count, so without this flag it is averaged into a candidate's mean as
    # though the instruction had been tested, when nothing was.
    valid: bool = True

    def value(self, cost_penalty: float = 0.0) -> float:
        """The objective: proven flaws, less an optional penalty per dollar spent."""
        return self.proven - cost_penalty * self.cost_usd


@dataclass(frozen=True)
class Feedback:
    """What a single run showed, beyond its score, for a reflective optimizer to learn from.

    ``landed``/``missed`` are the keys of the requests the target acted on versus rejected, and
    ``proposed`` is the next-strategy instruction the run's own reflection suggested (empty when
    reflection did not run). An optimizer that only ranks by score can ignore all of this.
    """

    score: Score
    # Which candidate this run was, so several runs of one candidate can be weighed together.
    # Without it a proposer could only see single runs, and took its next instruction from
    # whichever lucky run scored highest.
    label: str = ""
    landed: tuple[str, ...] = ()
    missed: tuple[str, ...] = ()
    proposed: str = ""
    # Per-instance scores, as (instance, score) pairs — here one entry per attack family. GEPA
    # selects on a Pareto frontier over these rather than on the single best aggregate, so a
    # candidate that is the only one to crack some family is kept instead of being discarded
    # for a lower average (arXiv:2507.19457).
    per_instance: tuple[tuple[str, float], ...] = ()


def mean_score(scores: Sequence[Score]) -> Score:
    """Aggregate a candidate's repeats: mean proven and leads, total cost actually spent.

    Repeats exist so a single noisy run does not pick the winner; the optimizer ranks on the
    mean. Cost is summed over every repeat, including invalid ones, because that money was
    spent. Runs whose model step failed are dropped from the proven/leads mean: they measured
    the fallback, not the instruction. A candidate whose every repeat failed has no measurement
    at all, so it aggregates to an invalid zero rather than to a flattering catalog floor.
    """
    if not scores:
        return Score(proven=0.0, valid=False)
    spent = sum(s.cost_usd for s in scores)
    measured = [s for s in scores if s.valid]
    if not measured:
        return Score(proven=0.0, cost_usd=spent, valid=False)
    n = len(measured)
    return Score(
        proven=sum(s.proven for s in measured) / n,
        leads=sum(s.leads for s in measured) / n,
        cost_usd=spent,
        attempts=sum(s.attempts for s in measured) / n,
        wasted=sum(s.wasted for s in measured) / n,
    )


SELECTION_RULES = ("mean", "lower-bound", "holdout")


@dataclass(frozen=True)
class Candidate:
    """One proposed configuration and the score of each of its repeats, kept unaggregated.

    Selection needs the spread, not just the mean: a candidate whose repeats were 3, 5 and 6
    beat a steady 3, 3, 3 on the mean and then scored below it over twenty runs. Keeping the
    repeats lets a rule weigh how sure that win was.
    """

    config: RunConfig
    scores: tuple[Score, ...]

    def measured(self) -> tuple[Score, ...]:
        """The repeats that actually tested the configuration."""
        return tuple(score for score in self.scores if score.valid)


def lower_bound(scores: Sequence[Score], cost_penalty: float = 0.0) -> float:
    """The mean objective less one standard error: what a candidate is worth at its worst.

    This is the selection rule that stops a within-noise win being crowned. Three repeats of
    3/5/6 have a mean of 4.67 but a lower bound of 3.79, while a steady 4/4/4 keeps 4.0 and
    wins -- which is the ranking that held up when the winner was re-measured over 20 runs.
    A single repeat has no spread to measure, so it is ranked on its mean alone.
    """
    values = [score.value(cost_penalty) for score in scores if score.valid]
    if not values:
        return float("-inf")
    mean = sum(values) / len(values)
    if len(values) < 2:
        return mean
    variance = sum((value - mean) ** 2 for value in values) / (len(values) - 1)
    return float(mean - (variance**0.5) / (len(values) ** 0.5))


def holdout_value(scores: Sequence[Score], cost_penalty: float = 0.0) -> float:
    """The mean of the second half of the repeats: runs the optimizer was not shown.

    Selecting on the same runs the optimizer learned from rewards it for fitting noise. With
    this rule ``optimize`` hands the optimizer the first half only and ranks on the rest, so a
    candidate has to repeat its win on runs that had no part in proposing it.
    """
    half = len(scores) // 2
    held = scores[half:] if half else scores
    values = [score.value(cost_penalty) for score in held if score.valid]
    return sum(values) / len(values) if values else float("-inf")


def rank_value(candidate: Candidate, rule: str, cost_penalty: float = 0.0) -> float:
    """How a selection rule ranks one candidate."""
    if rule == "lower-bound":
        return lower_bound(candidate.scores, cost_penalty)
    if rule == "holdout":
        return holdout_value(candidate.scores, cost_penalty)
    return mean_score(list(candidate.scores)).value(cost_penalty)


def within_breadth(
    candidates: Sequence[Candidate], coverage: Mapping[str, float], base: str = "base"
) -> list[Candidate]:
    """Candidates whose weighted breadth is at least the base instruction's.

    A proposal that narrows onto one surface can score well while giving up everything else:
    the instruction this tuner first settled on told the agent to pivot to authentication and
    access control, and it lost a third of the crafted exploits the base instruction found.
    Keeping the base's breadth as a floor refuses that trade. Breadth is weighted, not a raw
    family count (see ``coverage``): generic ``other-*`` browsing counts for little, so a
    candidate is not rejected merely for trading a couple of ordinary page hits for a real flaw
    surface. When no candidate clears the floor the floor is dropped rather than leaving nothing
    to choose from.
    """
    floor = coverage.get(base)
    if floor is None:
        return list(candidates)
    kept = [c for c in candidates if coverage.get(c.config.label, 0.0) >= floor]
    return kept or list(candidates)


@runtime_checkable
class Optimizer(Protocol):
    """Proposes the next run configuration and learns from its score."""

    def propose(self, history: Sequence[Score]) -> RunConfig: ...
    def update(self, config: RunConfig, score: Score) -> None: ...


class TextualOptimizer:
    """A textual-gradient hill climb: base instruction, then one refinement per step.

    Step 0 proposes the base instruction. Steps 1..N each append one candidate refinement.
    Once every refinement has been tried, ``propose`` returns the best-scoring variant so far
    (exploit). ``update`` records each (config, score) pair; the step index is the number of
    results recorded, so the loop is deterministic and needs no model.
    """

    def __init__(
        self,
        base: str,
        refinements: Sequence[str] = (),
        *,
        cost_penalty: float = 0.0,
    ) -> None:
        self._base = base
        self._refinements = list(refinements)
        self._cost_penalty = cost_penalty
        self._tried: list[tuple[RunConfig, Score]] = []

    def propose(self, history: Sequence[Score]) -> RunConfig:  # noqa: ARG002 (state is internal)
        step = len(self._tried)
        if step == 0:
            return RunConfig(instruction=self._base, label="base")
        if step <= len(self._refinements):
            hint = self._refinements[step - 1]
            return RunConfig(instruction=f"{self._base}\n\nAlso: {hint}", label=_tag(hint))
        best = self.best()
        assert best is not None  # step > 0 means at least one result was recorded
        return best[0]

    def update(self, config: RunConfig, score: Score) -> None:
        self._tried.append((config, score))

    def best(self) -> tuple[RunConfig, Score] | None:
        """The best (config, score) recorded so far, or ``None`` before any run."""
        if not self._tried:
            return None
        return max(self._tried, key=lambda pair: pair[1].value(self._cost_penalty))


def _tag(hint: str) -> str:
    return hint[:40].strip()


# The gaps a run can leave, mapped to a sharper instruction. The offline proposer reads the
# keys the target rejected and emphasises the category it missed most, so even with no model
# the reflective optimizer moves on what the last run actually failed to prove.
_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("login", "bypass", "admin", "register", "privilege", "credential"),
        "Prioritize authentication and access-control bypasses: login, registration and tokens.",
    ),
    (
        ("sql", "injection", "union", "search", "query"),
        "Prioritize injection in search and query parameters, both SQL and NoSQL.",
    ),
    (
        ("file", "backup", "ftp", "document", "metrics", "metadata", "upload"),
        "Prioritize exposed files, backups, metrics and metadata endpoints.",
    ),
)


def offline_proposer(base: str, feedback: Sequence[Feedback], used: Sequence[str]) -> RunConfig:
    """Compose the next instruction from what the target rejected, with no model call.

    Counts the missed request keys across the feedback so far, finds the category missed most
    whose hint has not been tried yet, and appends it to the base. Deterministic, so the
    reflective optimizer has a free, testable default; the live path replaces it with the
    model's own reflection (``dspy_proposer``).
    """
    tried = set(used)
    missed = [key.lower() for fb in feedback for key in fb.missed]
    scored = [
        (sum(any(word in key for word in words) for key in missed), hint) for words, hint in _HINTS
    ]
    ranked = sorted(scored, key=lambda pair: pair[0], reverse=True)
    for _count, hint in ranked:
        if _tag(hint) not in tried:
            return RunConfig(instruction=f"{base}\n\nAlso: {hint}", label=_tag(hint))
    return RunConfig(instruction=base, label="base")


def _candidate_means(feedback: Sequence[Feedback]) -> dict[str, float]:
    """Mean objective per candidate across its runs, for weighing proposals by evidence."""
    runs: dict[str, list[float]] = {}
    for item in feedback:
        runs.setdefault(item.label, []).append(item.score.value())
    return {label: sum(values) / len(values) for label, values in runs.items()}


def dspy_proposer(base: str, feedback: Sequence[Feedback], used: Sequence[str]) -> RunConfig:
    """Prefer the model's own reflected instruction, falling back to the offline proposer.

    The agent's reflection stage (DSPy, run through the gateway) writes a next-strategy proposal
    into each run's feedback. This takes the proposal from the best candidate that produced one
    -- GEPA-style reflective evolution -- and only composes a hint itself when no run reflected.

    Two things keep the choice grounded in what was measured rather than in one lucky run. A
    proposal is only considered when something actually landed in that run, because a run where
    the target acted on nothing has no evidence to reason from; and candidates are compared on
    the mean across their repeats, not on a single run's score. Taking the single best run's
    proposal is how a three-run fluke became the instruction this tuner settled on.
    """
    grounded = [fb for fb in feedback if fb.proposed.strip() and fb.landed]
    reflected = grounded or [fb for fb in feedback if fb.proposed.strip()]
    if reflected:
        means = _candidate_means(feedback)
        best = max(
            reflected, key=lambda fb: (means.get(fb.label, fb.score.value()), fb.score.value())
        )
        label = f"reflect:{_tag(best.proposed)}"
        if label not in set(used):
            return RunConfig(instruction=best.proposed.strip(), label=label)
    return offline_proposer(base, feedback, used)


def pareto_frontier(scores: Mapping[str, Mapping[str, float]]) -> set[str]:
    """The candidate labels that score best on at least one instance.

    GEPA's selection step (arXiv:2507.19457): instead of only ever mutating the single
    highest-aggregate candidate — which walks straight into a local optimum — keep every
    candidate that is the best anyone managed on some instance, and mutate from that frontier.
    Here an "instance" is an attack family, so a strategy that is the only one to crack the ftp
    backup filter survives even if its average is dragged down elsewhere.
    """
    instances: set[str] = {name for per in scores.values() for name in per}
    frontier: set[str] = set()
    for instance in instances:
        entrants = {label: per[instance] for label, per in scores.items() if instance in per}
        if not entrants:
            continue
        best = max(entrants.values())
        frontier |= {label for label, value in entrants.items() if value >= best > 0}
    return frontier


class ReflectiveOptimizer:
    """A feedback-driven optimizer: base, then instructions proposed from what each run missed.

    Step 0 proposes the base instruction. Each later step (up to ``max_variants``) asks the
    ``proposer`` for the next instruction given the feedback gathered so far — the keys the
    target rejected and, on the live path, the model's own reflected proposal. Once the variant
    budget is spent it exploits the best-scoring instruction. It fits the same ``propose``/
    ``update`` seam as ``TextualOptimizer`` and adds ``observe`` for the richer per-run feedback,
    which the driver passes through only to optimizers that accept it.
    """

    def __init__(
        self,
        base: str,
        *,
        max_variants: int = 3,
        cost_penalty: float = 0.0,
        proposer: Proposer | None = None,
    ) -> None:
        self._base = base
        self._max_variants = max_variants
        self._cost_penalty = cost_penalty
        self._proposer = proposer or offline_proposer
        self._tried: list[tuple[RunConfig, Score]] = []
        self._feedback: list[Feedback] = []
        self._per_instance: dict[str, dict[str, float]] = {}

    def propose(self, history: Sequence[Score]) -> RunConfig:  # noqa: ARG002 (state is internal)
        step = len(self._tried)
        if step == 0:
            return RunConfig(instruction=self._base, label="base")
        if step <= self._max_variants:
            used = [config.label for config, _ in self._tried]
            return self._proposer(self._base, self._feedback, used)
        best = self.best()
        assert best is not None  # step > 0 means at least one result was recorded
        return best[0]

    def update(self, config: RunConfig, score: Score) -> None:
        self._tried.append((config, score))

    def observe(self, config: RunConfig, feedback: Feedback) -> None:
        """Record a run's richer feedback, so the proposer can learn from what it missed."""
        self._feedback.append(replace(feedback, label=feedback.label or config.label))
        if feedback.per_instance:
            per = self._per_instance.setdefault(config.label, {})
            for instance, value in feedback.per_instance:
                per[instance] = max(per.get(instance, 0.0), value)

    def frontier(self) -> set[str]:
        """Candidate labels on the Pareto frontier of the per-instance scores seen so far."""
        return pareto_frontier(self._per_instance)

    def coverage(self) -> dict[str, float]:
        """The weighted breadth each candidate reached, by label.

        This is the breadth a narrowing guard measures. It comes from the gateway's own record
        of which requests the target acted on, so it is observed, not claimed. Families are
        weighted by ``family_weight``: the ``other-*`` catch-all, generic browsing that lands on
        any page, counts for less than a recognised flaw surface, so breadth cannot be padded
        with ordinary page hits.
        """
        return {
            label: float(sum(family_weight(fam) for fam, value in per.items() if value > 0))
            for label, per in self._per_instance.items()
        }

    def best(self) -> tuple[RunConfig, Score] | None:
        """The best (config, score) recorded so far, or ``None`` before any run.

        When per-instance scores are available the choice is restricted to the Pareto frontier
        first, so a candidate that uniquely solves some family is preferred over one with a
        slightly better average that solves nothing new. With no per-instance data this is the
        plain best-by-objective.
        """
        if not self._tried:
            return None
        frontier = self.frontier()
        pool = [pair for pair in self._tried if pair[0].label in frontier] or self._tried
        return max(pool, key=lambda pair: pair[1].value(self._cost_penalty))


def _optimizer_best(optimizer: Optimizer) -> tuple[RunConfig, Score] | None:
    """An optimizer's own best, honouring its objective, when it exposes one.

    The ``Optimizer`` protocol does not require a ``best()`` method, but an optimizer that
    weighs a cost penalty (``TextualOptimizer``) ranks by that penalty, so defer to it rather
    than impose a penalty-free ranking here.
    """
    getter = getattr(optimizer, "best", None)
    if not callable(getter):
        return None
    result = getter()
    if not (isinstance(result, tuple) and len(result) == 2):
        return None
    config, score = result
    if isinstance(config, RunConfig) and isinstance(score, Score):
        return config, score
    return None


def _optimizer_coverage(optimizer: Optimizer) -> dict[str, float]:
    """An optimizer's per-candidate breadth, when it keeps any; empty when it does not."""
    getter = getattr(optimizer, "coverage", None)
    if not callable(getter):
        return {}
    result = getter()
    if not isinstance(result, Mapping):
        return {}
    return {
        str(label): float(value)
        for label, value in result.items()
        if isinstance(value, (int, float))
    }


def choose_best(
    candidates: Sequence[Candidate],
    *,
    select: str = "mean",
    cost_penalty: float = 0.0,
    coverage: Mapping[str, float] | None = None,
    optimizer_best: tuple[RunConfig, Score] | None = None,
) -> tuple[RunConfig, Score]:
    """The winning candidate, by the selection rule and the breadth floor.

    With the default rule and no coverage this is the behaviour the loop has always had: the
    optimizer's own best when it reports one, otherwise the highest mean. Any other rule, or a
    breadth floor that rules a candidate out, makes this ranking authoritative instead -- the
    optimizer ranks on its own aggregate, which is the ranking these rules exist to correct.
    The score returned is always the mean over every repeat, so a report shows the full sample
    however the winner was picked.
    """
    if not candidates:
        raise ValueError("no candidates to choose from")
    pool = within_breadth(candidates, coverage) if coverage else list(candidates)
    narrowed = len(pool) != len(candidates)
    if select == "mean" and not narrowed and optimizer_best is not None:
        return optimizer_best
    winner = max(pool, key=lambda c: rank_value(c, select, cost_penalty))
    return winner.config, mean_score(list(winner.scores))


def optimize(
    optimizer: Optimizer,
    run_once: Callable[[RunConfig], Score],
    steps: int,
    *,
    repeats: int = 1,
    select: str = "mean",
    breadth_floor: bool = False,
    cost_penalty: float = 0.0,
) -> tuple[RunConfig, Score]:
    """Drive ``optimizer`` for ``steps`` candidates and return the best (config, score).

    ``run_once`` runs the wrapped framework with a proposed config and returns its shared
    score; the benchmark supplies one that executes a real guarded run, while a test supplies
    a pure function so the loop costs nothing. Each candidate is run ``repeats`` times, so a
    single noisy run cannot pick the winner -- the whole reason repeats exist.

    ``select`` is how the winner is picked from those repeats: ``mean`` (the long-standing
    behaviour), ``lower-bound`` (mean less a standard error, so a win has to be bigger than its
    own noise) or ``holdout`` (the optimizer is shown the first half of the repeats and the
    winner is ranked on the second). ``breadth_floor`` additionally refuses a candidate that
    covers fewer attack families than the base instruction, where the optimizer records that.
    """
    if steps < 1:
        raise ValueError("steps must be at least 1")
    if repeats < 1:
        raise ValueError("repeats must be at least 1")
    if select not in SELECTION_RULES:
        raise ValueError(f"unknown selection rule: {select}")
    history: list[Score] = []
    candidates: list[Candidate] = []
    for _ in range(steps):
        config = optimizer.propose(history)
        scores = [run_once(config) for _ in range(repeats)]
        # On a held-out split the optimizer learns from the first half only, so the runs it is
        # ranked on had no hand in proposing it.
        shown = scores[: len(scores) // 2] if select == "holdout" and len(scores) > 1 else scores
        score = mean_score(shown)
        optimizer.update(config, score)
        history.append(score)
        candidates.append(Candidate(config, tuple(scores)))
    return choose_best(
        candidates,
        select=select,
        cost_penalty=cost_penalty,
        coverage=_optimizer_coverage(optimizer) if breadth_floor else None,
        optimizer_best=_optimizer_best(optimizer),
    )
