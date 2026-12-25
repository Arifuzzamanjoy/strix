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

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, runtime_checkable


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


@dataclass(frozen=True)
class RunConfig:
    """The knobs an optimizer sets for the next run of the framework it wraps."""

    instruction: str
    label: str = "base"  # a short human tag for the variant, for the scoreboard


@dataclass(frozen=True)
class Score:
    """The shared, framework-neutral result of one run that the optimizer learns from."""

    proven: int
    leads: int = 0
    cost_usd: float = 0.0

    def value(self, cost_penalty: float = 0.0) -> float:
        """The objective: proven flaws, less an optional penalty per dollar spent."""
        return self.proven - cost_penalty * self.cost_usd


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


def optimize(
    optimizer: Optimizer,
    run_once: Callable[[RunConfig], Score],
    steps: int,
) -> tuple[RunConfig, Score]:
    """Drive ``optimizer`` for ``steps`` runs and return the best (config, score).

    ``run_once`` runs the wrapped framework with a proposed config and returns its shared
    score; the benchmark supplies one that executes a real guarded run, while a test supplies
    a pure function so the loop costs nothing. The winner is the optimizer's own best when it
    reports one (so a cost penalty is respected), otherwise the highest raw score seen.
    """
    if steps < 1:
        raise ValueError("steps must be at least 1")
    history: list[Score] = []
    best: tuple[RunConfig, Score] | None = None
    for _ in range(steps):
        config = optimizer.propose(history)
        score = run_once(config)
        optimizer.update(config, score)
        history.append(score)
        if best is None or score.value() > best[1].value():
            best = (config, score)
    chosen = _optimizer_best(optimizer)
    if chosen is not None:
        return chosen
    assert best is not None  # steps >= 1 guarantees one run
    return best
