"""Tune the DSPy agent's strategy instruction against the proven-flaws count.

This is the real bench loop behind the optimizer seam (``harness/optimize.py``): it wraps the
``dspy`` adapter, proposes a strategy instruction each trial, runs the agent through the
normal guarded runner against a brand-new Juice Shop, and scores the trial by the challenges
the target itself marks solved — the same framework-neutral "Proven flaws" the benchmark uses.
The optimizer learns from that score and settles on the best instruction.

    uv run --no-sync python -m harness.tune --scope scope-bench-active.json --mock   # no spend
    uv run --no-sync python -m harness.tune --scope scope-bench-active.json --steps 4 # live

``TextualOptimizer`` (a textual-gradient hill climb) is the default and needs no model itself.
The loop is written so a different ``Optimizer`` — a DSPy ``GEPA``/``MIPROv2`` run that reads
the per-trial feedback — can be dropped in without touching the scoring or the runner.

The instruction only steers the model's *extra* attack proposals; the deterministic catalog
runs every trial, so with ``--mock`` (no model call, no spend) every trial scores the catalog
floor. That proves the loop end to end for free; live trials show the instruction moving the
score.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from harness.__main__ import RUNS_DIR, key_spent, model_settings, say
from harness.bench import newest_run, parse_run
from harness.lab import JuiceShop, LabError, newly_solved
from harness.optimize import RunConfig, Score, TextualOptimizer, optimize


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


def score_from(proven: int, info: dict[str, object]) -> Score:
    """Build the shared score from a run's proven count and its parsed result."""
    leads = info.get("leads")
    cost = info.get("key_spend")
    return Score(
        proven=proven,
        leads=int(leads) if isinstance(leads, (int, float)) else 0,
        cost_usd=float(cost) if isinstance(cost, (int, float)) else 0.0,
    )


def run_dspy(
    scope: str, target: str, model: str, instruction: str, *, mock: bool, max_budget: float | None
) -> int:
    """Run the dspy adapter once through the guarded runner with this instruction."""
    env = dict(os.environ)
    env["STRIX_LLM"] = model
    env["DSPY_INSTRUCTION"] = instruction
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
        )
        run_dir = newest_run("dspy", started)
        info = parse_run(run_dir) if run_dir else {}
        try:
            gained = newly_solved(before, self.lab.solved())
        except LabError as exc:
            say(f"    warning: could not read solved ({exc}); scoring 0")
            self.trials.append(Trial(config.label, 0, 0, 0.0, skipped=True))
            return Score(proven=0)
        score = score_from(len(gained), info)
        self.trials.append(Trial(config.label, score.proven, score.leads, score.cost_usd))
        say(
            f"<<< {config.label}: proven={score.proven} leads={score.leads} "
            f"cost=${score.cost_usd:.4f}"
        )
        return score

    def _spent(self) -> float:
        if self.mock or self.baseline is None:
            return 0.0
        now = key_spent(self.key)
        return 0.0 if now is None else now - self.baseline

    def _budget(self, spent: float) -> float | None:
        if self.mock or self.baseline is None:
            return None
        return min(self.scope_cap, max(0.0, self.stop_at - spent))


def render_report(
    base_proven: int, best: tuple[RunConfig, Score], trials: list[Trial], spent: float
) -> str:
    config, score = best
    lines = [
        f"# Optimizer run — {datetime.now(UTC):%Y-%m-%d %H:%M UTC}",
        "",
        f"Trials: {len(trials)} · proven before (base): {base_proven} · "
        f"proven after (best): {score.proven}",
        f"Best instruction: {config.instruction}",
        "",
        "| # | Variant | Proven | Unproven | Cost (USD) |",
        "|--:|---|--:|--:|--:|",
    ]
    for i, t in enumerate(trials, 1):
        label = f"{t.label} (skipped)" if t.skipped else t.label
        lines.append(f"| {i} | {label} | {t.proven} | {t.leads} | {t.cost_usd:.4f} |")
    lines += ["", f"**Total measured model cost: ${spent:.4f}.**"]
    return "\n".join(lines) + "\n"


def tune(args: argparse.Namespace) -> tuple[int, str]:
    refinements = list(DEFAULT_REFINEMENTS)
    steps = args.steps if args.steps is not None else 1 + len(refinements)
    optimizer = TextualOptimizer(DEFAULT_BASE, refinements, cost_penalty=args.cost_penalty)

    if args.dry_run:
        say(f"would run {steps} trial(s) against {args.target} (scope {args.scope}):")
        for step in range(steps):
            if step == 0:
                label = "base"
            elif step <= len(refinements):
                label = refinements[step - 1]
            else:
                label = "exploit best"
            say(f"  {step + 1}. {label}")
        return 0, ""

    _, key, _ = model_settings()
    live = not args.mock
    baseline = key_spent(key) if live else None
    if live and baseline is None:
        say("warning: could not read the key's spend; relying on the per-run gateway cap only")

    tuner = Tuner(
        scope=str(args.scope),
        target=args.target,
        model=args.model,
        mock=args.mock,
        lab=JuiceShop(),
        stop_at=max(0.0, args.budget_usd - args.margin_usd),
        scope_cap=args.budget_usd,
        key=key,
        baseline=baseline,
        min_trial_usd=args.min_trial_usd,
        trials=[],
    )
    best = optimize(optimizer, tuner.run_once, steps)
    spent = 0.0
    if live and baseline is not None and (final := key_spent(key)) is not None:
        spent = max(0.0, final - baseline)
    if spent <= 0:
        spent = sum(t.cost_usd for t in tuner.trials)
    base_proven = tuner.trials[0].proven if tuner.trials else 0
    report = render_report(base_proven, best, tuner.trials, spent)
    return 0, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness.tune", description=__doc__)
    parser.add_argument("--scope", type=Path, default=Path("scope-bench-active.json"))
    parser.add_argument("--target", default="http://juice.test:3001")
    parser.add_argument("--model", default="openrouter/openai/gpt-4o-mini")
    parser.add_argument("--steps", type=int, help="trials to run (default: base + each hint)")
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
