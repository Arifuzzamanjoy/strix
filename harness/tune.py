"""Tune the DSPy agent's strategy instruction against the proven-flaws count.

This is the real bench loop behind the optimizer seam (``harness/optimize.py``): it wraps the
``dspy`` adapter, proposes a strategy instruction each trial, runs the agent through the
normal guarded runner against a brand-new Juice Shop, and scores the trial by the challenges
the target itself marks solved — the same framework-neutral "Proven flaws" the benchmark uses.
The optimizer learns from that score and settles on the best instruction.

    uv run --no-sync python -m harness.tune --scope scope-bench-active.json --mock   # no spend
    uv run --no-sync python -m harness.tune --scope scope-bench-active.json --steps 4 # live

``TextualOptimizer`` (a textual-gradient hill climb) is the default and needs no model itself.
``--optimizer reflective`` is the feedback-driven path: it reads what each run landed and
missed and, on a live run, the model's own GEPA-style reflection (one extra gateway call per
trial), then proposes the next instruction from the gaps.

Because the deterministic catalog proves ~10 challenges every trial, it hides whatever the
instruction adds. Two knobs score the model's own contribution instead: ``--catalog off`` runs
the model alone, and ``--credit beyond-catalog`` keeps the catalog but counts only challenges
past a free, mock-measured floor. ``--repeats`` runs each candidate several times and ranks on
the mean, so a single noisy run cannot pick the winner. Trial cost comes from the gateway's own
per-response figure, not the lagging account meter, so the budget guard never overshoots.

With ``--mock`` (no model call, no spend) every trial scores the catalog floor, which proves
the loop end to end for free; live trials show the instruction moving the score.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from harness import traces
from harness.__main__ import RUNS_DIR, key_spent, model_settings, say
from harness.bench import newest_run, parse_run
from harness.frameworks.dspy_agent import SAVED as DSPY_FINDINGS
from harness.lab import Challenge, JuiceShop, LabError, newly_solved
from harness.optimize import (
    Feedback,
    Optimizer,
    ReflectiveOptimizer,
    RunConfig,
    Score,
    TextualOptimizer,
    dspy_proposer,
    optimize,
)


if TYPE_CHECKING:
    from collections.abc import Sequence


# The hill climb starts from a plain instruction and tries one strategy hint per step, then
# settles on whichever scored best. These are deliberately generic so the model, not the
# wording, does the work.
DEFAULT_BASE = (
    "Probe the authorized target for exploitable weaknesses and propose concrete HTTP "
    "requests that would prove them."
)
DEFAULT_REFINEMENTS = (
    "Prioritize authentication and access-control bypasses: login, registration and tokens.",
    "Prioritize injection in search and query parameters, both SQL and NoSQL.",
    "Prioritize exposed files, backups, metrics and metadata endpoints.",
)


@dataclass(frozen=True)
class Trial:
    """One recorded optimization trial, for the report."""

    label: str
    proven: int
    leads: int
    cost_usd: float
    skipped: bool = False
    # The model step failed, so this row measured the fallback and not the instruction. It is
    # reported (the money was spent) but kept out of the candidate's mean.
    degraded: bool = False


def score_from(proven: int, info: dict[str, object], *, valid: bool = True) -> Score:
    """Build the shared score from a run's proven count and its parsed result.

    Cost is the gateway's own per-response figure (immediate and exact for this run), falling
    back to the key-delta field only when the gateway reported none. The lagging account meter
    is never used for a trial's cost, so a cheap trial is not recorded as $0 while the money
    was really spent.
    """
    leads = info.get("leads")
    cost = info.get("gateway_spend")
    if not isinstance(cost, (int, float)) or isinstance(cost, bool):
        cost = info.get("key_spend")
    return Score(
        proven=proven,
        leads=int(leads) if isinstance(leads, (int, float)) else 0,
        cost_usd=float(cost)
        if isinstance(cost, (int, float)) and not isinstance(cost, bool)
        else 0.0,
        valid=valid,
    )


def model_worked(run_dir: Path | None) -> bool:
    """Whether the run's model step actually produced an answer.

    A failed model step is not a measurement of the instruction: the agent falls back to the
    deterministic catalog (or, with the catalog off, to recon alone) and still reports a proven
    count, so the trial reads as healthy. Scoring those runs poisons a candidate's mean with
    rows that had no model in them — on the last benchmark that was 10 of 20 runs, and 2 of the
    6 tuning trials, every one of them an empty-response parse failure.
    """
    data = _agent_findings(run_dir)
    model = data.get("model")
    if not isinstance(model, dict):
        return True  # nothing recorded (an older run): take it at face value
    if not model.get("attempted"):
        return True  # mock run: no model was meant to answer
    return bool(model.get("ok"))


def _agent_findings(run_dir: Path | None) -> dict[str, object]:
    if run_dir is None:
        return {}
    try:
        data = json.loads((run_dir / DSPY_FINDINGS).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def per_family(data: dict[str, object]) -> tuple[tuple[str, float], ...]:
    """How many attacks landed in each attack family, from the run's own records.

    These are the per-instance scores the reflective optimizer puts on a Pareto frontier, so a
    strategy that is the only one to crack a family is kept rather than averaged away.
    """
    attacks = data.get("attacks")
    if not isinstance(attacks, list):
        return ()
    landed: dict[str, float] = {}
    for item in attacks:
        if not isinstance(item, dict):
            continue
        method = str(item.get("method") or "GET").upper()
        path = str(item.get("path") or "")
        if not path.startswith("/"):
            continue
        name = traces.family(method, path)
        landed.setdefault(name, 0.0)
        if traces.landed_status(item.get("status")):
            landed[name] += 1.0
    return tuple(sorted(landed.items()))


def read_feedback(run_dir: Path | None, score: Score) -> Feedback:
    """The run's landed/missed keys and reflected proposal, for a feedback-driven optimizer."""
    data = _agent_findings(run_dir)
    raw_landed = data.get("landed")
    raw_missed = data.get("missed")
    proposed = data.get("proposed_instruction")
    landed = raw_landed if isinstance(raw_landed, list) else []
    missed = raw_missed if isinstance(raw_missed, list) else []
    return Feedback(
        score=score,
        landed=tuple(str(x) for x in landed),
        missed=tuple(str(x) for x in missed),
        proposed=proposed if isinstance(proposed, str) else "",
        per_instance=per_family(data),
    )


def run_dspy(
    scope: str,
    target: str,
    model: str,
    instruction: str,
    *,
    mock: bool,
    max_budget: float | None,
    catalog: bool = True,
    reason: str = "predict",
    reflect: bool = False,
    demos: str = "",
) -> int:
    """Run the dspy adapter once through the guarded runner with this instruction and knobs."""
    env = dict(os.environ)
    env["STRIX_LLM"] = model
    env["DSPY_INSTRUCTION"] = instruction
    env["DSPY_CATALOG"] = "1" if catalog else "0"
    env["DSPY_REASON"] = reason
    env["DSPY_REFLECT"] = "1" if reflect else "0"
    env["DSPY_DEMOS"] = demos
    if mock:
        env["DSPY_MOCK"] = "1"
    command = [
        sys.executable,
        "-m",
        "harness",
        "run",
        "--framework",
        "dspy",
        "--scope",
        scope,
        "--target",
        target,
    ]
    if max_budget is not None:
        command += ["--max-budget", f"{max_budget:.6f}"]
    return subprocess.run(command, env=env, check=False).returncode  # noqa: S603


@dataclass
class Tuner:
    """Holds the run settings and records each trial as the optimizer drives the loop."""

    scope: str
    target: str
    model: str
    mock: bool
    lab: JuiceShop
    stop_at: float  # absolute spend ceiling (0 when mock / not budget-bound)
    scope_cap: float
    key: str
    baseline: float | None
    min_trial_usd: float
    trials: list[Trial]
    # Optimizer knobs. ``catalog`` off scores the model's own contribution with the
    # deterministic floor removed; ``credit`` "beyond-catalog" keeps the catalog but counts only
    # challenges past ``floor_keys`` (an empirically measured floor). ``reason``/``reflect`` pick
    # the ReAct loop and the in-container reflection. ``optimizer`` is set so richer per-run
    # feedback can be handed to a feedback-driven optimizer.
    catalog: bool = True
    credit: str = "all"
    floor_keys: frozenset[str] = frozenset()
    reason: str = "predict"
    reflect: bool = False
    # Attack demos mined from earlier runs' logs, as JSON; empty for an unseeded run.
    demos: str = ""
    optimizer: Optimizer | None = None
    # Running total of this run's real model spend, summed from each trial's gateway figure.
    # Immediate and exact, so the budget guard never overshoots waiting on the account meter.
    spent_gateway: float = 0.0

    def run_once(self, config: RunConfig) -> Score:
        spent = self._spent()
        max_budget = self._budget(spent)
        if max_budget is not None and max_budget < self.min_trial_usd:
            say(f"    budget spent (${spent:.4f}); skipping {config.label}")
            self.trials.append(Trial(config.label, 0, 0, 0.0, skipped=True))
            return Score(proven=0)
        try:
            before = self.lab.reset()
        except LabError as exc:
            say(f"    warning: no fresh target ({exc}); scoring 0")
            self.trials.append(Trial(config.label, 0, 0, 0.0, skipped=True))
            return Score(proven=0)
        say(f">>> trial {len(self.trials) + 1}: {config.label}")
        started = datetime.now(UTC)
        run_dspy(
            self.scope,
            self.target,
            self.model,
            config.instruction,
            mock=self.mock,
            max_budget=max_budget,
            catalog=self.catalog,
            reason=self.reason,
            reflect=self.reflect,
            demos=self.demos,
        )
        run_dir = newest_run("dspy", started)
        info = parse_run(run_dir) if run_dir else {}
        try:
            gained = newly_solved(before, self.lab.solved())
        except LabError as exc:
            say(f"    warning: could not read solved ({exc}); scoring 0")
            self.trials.append(Trial(config.label, 0, 0, 0.0, skipped=True))
            return Score(proven=0)
        worked = model_worked(run_dir)
        score = score_from(self._credited(gained), info, valid=worked)
        self.spent_gateway += score.cost_usd
        self.trials.append(
            Trial(
                config.label,
                int(score.proven),
                int(score.leads),
                score.cost_usd,
                degraded=not worked,
            )
        )
        self._observe(config, run_dir, score)
        note = "" if worked else "  [model step failed: not counted as a measurement]"
        say(
            f"<<< {config.label}: proven={int(score.proven)} leads={int(score.leads)} "
            f"cost=${score.cost_usd:.4f}{note}"
        )
        return score

    def _credited(self, gained: list[Challenge]) -> int:
        """How many solved challenges to credit: all of them, or only those past the floor.

        "beyond-catalog" counts only challenges whose key is not in the measured catalog floor,
        so the model's own contribution is scored rather than the deterministic catalog that
        runs every trial regardless of the instruction.
        """
        if self.credit != "beyond-catalog":
            return len(gained)
        return sum(1 for c in gained if c.key not in self.floor_keys)

    def _observe(self, config: RunConfig, run_dir: Path | None, score: Score) -> None:
        """Hand the run's richer feedback to the optimizer, if it accepts it (duck-typed)."""
        observe = getattr(self.optimizer, "observe", None)
        if callable(observe):
            observe(config, read_feedback(run_dir, score))

    def _spent(self) -> float:
        if self.mock:
            return 0.0
        return self.spent_gateway

    def _budget(self, spent: float) -> float | None:
        if self.mock:
            return None
        return min(self.scope_cap, max(0.0, self.stop_at - spent))


def _by_candidate(trials: list[Trial]) -> list[tuple[str, int, float]]:
    """Group the per-run trials by variant, keeping first-seen order: (label, runs, mean proven).

    With repeats each variant runs several times; the optimizer ranks on the mean, so the report
    shows it, and a single lucky run is not read as the variant's score.
    """
    order: list[str] = []
    runs: dict[str, list[int]] = {}
    for t in trials:
        if t.skipped or t.degraded:  # a degraded row measured the fallback, not the instruction
            continue
        if t.label not in runs:
            runs[t.label] = []
            order.append(t.label)
        runs[t.label].append(t.proven)
    return [(label, len(runs[label]), sum(runs[label]) / len(runs[label])) for label in order]


def render_report(
    base_proven: float, best: tuple[RunConfig, Score], trials: list[Trial], spent: float
) -> str:
    config, score = best
    lines = [
        f"# Optimizer run — {datetime.now(UTC):%Y-%m-%d %H:%M UTC}",
        "",
        f"Trials: {len(trials)} · proven before (base): {base_proven:g} · "
        f"proven after (best): {score.proven:g}",
        f"Best instruction: {config.instruction}",
        "",
        "| # | Variant | Proven | Unproven | Cost (USD) |",
        "|--:|---|--:|--:|--:|",
    ]
    for i, t in enumerate(trials, 1):
        label = t.label
        if t.skipped:
            label = f"{t.label} (skipped)"
        elif t.degraded:
            label = f"{t.label} (model failed, not counted)"
        lines.append(f"| {i} | {label} | {t.proven} | {t.leads} | {t.cost_usd:.4f} |")
    candidates = _by_candidate(trials)
    if len(candidates) < len([t for t in trials if not (t.skipped or t.degraded)]):
        lines += ["", "By variant (mean proven over repeats):", ""]
        lines += [f"- {label}: {mean:.1f} over {n} run(s)" for label, n, mean in candidates]
    lines += ["", f"**Total measured model cost: ${spent:.4f}.**"]
    return "\n".join(lines) + "\n"


def build_optimizer(args: argparse.Namespace, refinements: list[str]) -> Optimizer:
    """The optimizer to drive. TextualOptimizer is the default; reflective is the feedback-
    driven path that reads what each run missed (and, live, the model's own reflection)."""
    if args.optimizer == "reflective":
        return ReflectiveOptimizer(
            DEFAULT_BASE,
            max_variants=len(refinements),
            cost_penalty=args.cost_penalty,
            proposer=dspy_proposer,
        )
    return TextualOptimizer(DEFAULT_BASE, refinements, cost_penalty=args.cost_penalty)


def measure_floor(lab: JuiceShop, scope: str, target: str, model: str) -> frozenset[str]:
    """The challenge keys the deterministic catalog proves on its own, measured for free.

    A mock run (no model call, no spend) runs the catalog against a fresh target; whatever it
    solves is the floor the "beyond-catalog" credit subtracts, so a tuned trial is scored on
    what the model added rather than on the catalog that runs every trial regardless.
    """
    say("measuring catalog floor (mock, no spend)…")
    try:
        before = lab.reset()
        run_dspy(scope, target, model, "", mock=True, max_budget=None, catalog=True)
        keys = frozenset(c.key for c in newly_solved(before, lab.solved()))
    except LabError as exc:
        say(f"    warning: floor probe failed ({exc}); crediting all solved")
        return frozenset()
    say(f"    catalog floor: {len(keys)} challenge(s)")
    return keys


def _base_mean(trials: list[Trial]) -> float:
    base = [t.proven for t in trials if t.label == "base" and not (t.skipped or t.degraded)]
    return sum(base) / len(base) if base else 0.0


def mine_demos(holdout_families: Sequence[str]) -> tuple[str, str]:
    """Mine attack demos from the runs already logged here, holding whole families out.

    Returns the JSON the agent consumes and a human summary for the report. Demos come from the
    train side only, so a held-out family is a part of the target the model is handed no answers
    for — the difference between a demo set that transfers and one that pastes in the catalog.
    """
    signatures = traces.aggregate(traces.load_traces(RUNS_DIR))
    if not signatures:
        return "", "no logged attack traces to mine"
    dataset = traces.build_dataset(signatures, holdout_families)
    return json.dumps(traces.demos(dataset)), traces.render(dataset)


def tune(args: argparse.Namespace) -> tuple[int, str]:
    refinements = list(DEFAULT_REFINEMENTS)
    steps = args.steps if args.steps is not None else 1 + len(refinements)
    optimizer = build_optimizer(args, refinements)
    live = not args.mock
    catalog = args.catalog != "off"
    # Reflection (the live DSPy optimizer path) only helps an optimizer that reads the proposal,
    # so it is enabled for the reflective optimizer on a live run, or forced with --reflect.
    reflect = args.reflect or (args.optimizer == "reflective" and live)

    if args.dry_run:
        say(f"would run {steps} candidate(s) x {args.repeats} repeat(s) against {args.target}")
        say(
            f"  optimizer={args.optimizer} catalog={'on' if catalog else 'off'} "
            f"credit={args.credit} reason={args.reason} reflect={'on' if reflect else 'off'} "
            f"demos={'on' if args.demos else 'off'}"
        )
        return 0, ""

    _, key, _ = model_settings()
    baseline = key_spent(key) if live else None
    if live and baseline is None:
        say("warning: could not read the key's spend; relying on the per-run gateway cap only")

    demos, demo_note = ("", "")
    if args.demos:
        demos, demo_note = mine_demos(args.holdout)
        say(f"mined demos from logged runs:\n{demo_note}")

    lab = JuiceShop()
    floor: frozenset[str] = frozenset()
    if args.credit == "beyond-catalog" and catalog:
        floor = measure_floor(lab, str(args.scope), args.target, args.model)

    tuner = Tuner(
        scope=str(args.scope),
        target=args.target,
        model=args.model,
        mock=args.mock,
        lab=lab,
        stop_at=max(0.0, args.budget_usd - args.margin_usd),
        scope_cap=args.budget_usd,
        key=key,
        baseline=baseline,
        min_trial_usd=args.min_trial_usd,
        trials=[],
        catalog=catalog,
        credit=args.credit,
        floor_keys=floor,
        reason=args.reason,
        reflect=reflect,
        demos=demos,
        optimizer=optimizer,
    )
    best = optimize(optimizer, tuner.run_once, steps, repeats=args.repeats)
    # The authoritative total is the gateway's own per-run figure, summed as trials ran; it is
    # immediate and exact. The account meter is only read as an after-the-fact cross-check.
    spent = tuner.spent_gateway
    if live and baseline is not None and (final := key_spent(key)) is not None:
        say(f"key meter delta: ${max(0.0, final - baseline):.4f} (settles higher; lags)")
    report = render_report(_base_mean(tuner.trials), best, tuner.trials, spent)
    return 0, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness.tune", description=__doc__)
    parser.add_argument("--scope", type=Path, default=Path("scope-bench-active.json"))
    parser.add_argument("--target", default="http://juice.test:3001")
    parser.add_argument("--model", default="openrouter/openai/gpt-4o-mini")
    parser.add_argument("--steps", type=int, help="candidates to try (default: base + each hint)")
    parser.add_argument("--repeats", type=int, default=1, help="runs per candidate, ranked by mean")
    parser.add_argument(
        "--optimizer",
        choices=("textual", "reflective"),
        default="textual",
        help="textual hill climb (default) or the feedback-driven reflective optimizer",
    )
    parser.add_argument(
        "--catalog",
        choices=("on", "off"),
        default="on",
        help="off scores the model alone, with the deterministic catalog floor removed",
    )
    parser.add_argument(
        "--credit",
        choices=("all", "beyond-catalog"),
        default="all",
        help="beyond-catalog credits only challenges past the measured catalog floor",
    )
    parser.add_argument(
        "--reason",
        choices=("predict", "react"),
        default="predict",
        help="single-shot Predict (default) or a dspy.ReAct HTTP tool loop",
    )
    parser.add_argument(
        "--reflect",
        action="store_true",
        help="force in-container reflection (auto-on for the reflective optimizer, live)",
    )
    parser.add_argument(
        "--demos",
        action="store_true",
        help="seed the agent with attack demos mined from the runs already logged here",
    )
    parser.add_argument(
        "--holdout",
        action="append",
        default=[],
        metavar="FAMILY",
        help="attack family to hold out of the demos (repeatable), e.g. ftp-backup",
    )
    parser.add_argument("--mock", action="store_true", help="no model call, no spend")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    parser.add_argument("--budget-usd", type=float, default=0.25)
    parser.add_argument("--margin-usd", type=float, default=0.05)
    parser.add_argument("--min-trial-usd", type=float, default=0.001)
    parser.add_argument("--cost-penalty", type=float, default=0.0)
    parser.add_argument("--out", type=Path, help="write the report here as well as to stdout")
    args = parser.parse_args(argv)

    rc, report = tune(args)
    if report:
        say("\n" + report)
        out = args.out or RUNS_DIR / f"tune-{datetime.now(UTC):%Y%m%d-%H%M%S}.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report, encoding="utf-8")
        say(f"wrote {out}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
