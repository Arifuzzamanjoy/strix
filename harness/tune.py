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
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from harness import traces
from harness.__main__ import RUNS_DIR, key_spent, model_settings, say
from harness.bench import newest_run, parse_run
from harness.frameworks.dspy_agent import SAVED as DSPY_FINDINGS
from harness.lab import (
    Challenge,
    JuiceShop,
    LabError,
    LandedBoard,
    Scoreboard,
    WebGoat,
    is_page_visit,
    newly_solved,
)
from harness.optimize import (
    SELECTION_RULES,
    Feedback,
    Optimizer,
    ReflectiveOptimizer,
    RunConfig,
    Score,
    TextualOptimizer,
    dspy_proposer,
    optimize,
)
from harness.scope import ScopeError


if TYPE_CHECKING:
    from collections.abc import Collection, Sequence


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

# The explicit opt-out for ``--holdout``: demos drawn from every family, nothing kept back.
NO_HOLDOUT = "none"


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
    # Requests this run made, and how many went to payloads the frozen dataset records as dead.
    attempts: int = 0
    wasted: int = 0


def attempts_and_waste(
    data: dict[str, object], dead: Collection[tuple[str, str]]
) -> tuple[int, int]:
    """How many requests the run made, and how many were spent on known-dead payloads.

    Measured against the frozen snapshot, not against a freshly mined set, so every arm of a
    comparison is judged by the same dataset even as the log directory keeps growing.
    """
    attacks = data.get("attacks")
    if not isinstance(attacks, list):
        return 0, 0
    tried: list[tuple[str, str]] = []
    for item in attacks:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "")
        if not path.startswith("/"):
            continue
        tried.append((str(item.get("method") or "GET").upper(), path))
    return len(tried), traces.wasted(dead, tried)


def score_from(
    proven: int,
    info: dict[str, object],
    *,
    valid: bool = True,
    attempts: int = 0,
    wasted: int = 0,
) -> Score:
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
        attempts=attempts,
        wasted=wasted,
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
    lab: Scoreboard  # JuiceShop / WebGoat (challenge record) or LandedBoard (training oracle)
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
    # What a trial is scored on. "crafted" counts only challenges a crafted exploit solved, the
    # same figure the benchmark reports as its headline; "proven" counts every challenge solved,
    # page visits included. Tuning on the second and reporting the first is how an instruction
    # that won the tuner by 4.67 against 3 came back at 1.55 crafted against a baseline of 2.90.
    objective: str = "crafted"
    floor_keys: frozenset[str] = frozenset()
    reason: str = "predict"
    reflect: bool = False
    # Attack demos mined from earlier runs' logs, as JSON; empty for an unseeded run.
    demos: str = ""
    # Payloads the frozen dataset records as never landing. Scoring reads this, not a freshly
    # mined set, so arms stay comparable while the log directory keeps growing underneath.
    dead: frozenset[tuple[str, str]] = frozenset()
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
        attempts, wasted = attempts_and_waste(_agent_findings(run_dir), self.dead)
        score = score_from(
            self._credited(gained), info, valid=worked, attempts=attempts, wasted=wasted
        )
        self.spent_gateway += score.cost_usd
        self.trials.append(
            Trial(
                config.label,
                int(score.proven),
                int(score.leads),
                score.cost_usd,
                degraded=not worked,
                attempts=attempts,
                wasted=wasted,
            )
        )
        self._observe(config, run_dir, score)
        note = "" if worked else "  [model step failed: not counted as a measurement]"
        say(
            f"<<< {config.label}: proven={int(score.proven)} leads={int(score.leads)} "
            f"wasted={wasted}/{attempts} cost=${score.cost_usd:.4f}{note}"
        )
        return score

    def _credited(self, gained: list[Challenge]) -> int:
        """How many solved challenges to credit, under this objective and credit rule.

        With the default objective a challenge the target marks solved merely because a page
        was fetched does not count: those are the ones any run collects, so including them
        rewards an instruction for the browsing every candidate does anyway. The two rules are
        independent -- "beyond-catalog" additionally drops challenges inside the measured
        catalog floor, so the model's own contribution is scored rather than the deterministic
        catalog that runs every trial regardless of the instruction.
        """
        counted = (
            gained if self.objective == "proven" else [c for c in gained if not is_page_visit(c)]
        )
        if self.credit != "beyond-catalog":
            return len(counted)
        return sum(1 for c in counted if c.key not in self.floor_keys)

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


def _by_candidate(trials: list[Trial]) -> list[tuple[str, int, float, float, float]]:
    """Group the per-run trials by variant: (label, runs, mean proven, mean wasted, attempts).

    With repeats each variant runs several times; the optimizer ranks on the mean, so the report
    shows it, and a single lucky run is not read as the variant's score. Wasted requests travel
    alongside because they are the half of the measurement that actually moves on a target where
    proven is close to saturated.
    """
    order: list[str] = []
    runs: dict[str, list[Trial]] = {}
    for t in trials:
        if t.skipped or t.degraded:  # a degraded row measured the fallback, not the instruction
            continue
        if t.label not in runs:
            runs[t.label] = []
            order.append(t.label)
        runs[t.label].append(t)
    out: list[tuple[str, int, float, float, float]] = []
    for label in order:
        rows = runs[label]
        n = len(rows)
        out.append(
            (
                label,
                n,
                sum(t.proven for t in rows) / n,
                sum(t.wasted for t in rows) / n,
                sum(t.attempts for t in rows) / n,
            )
        )
    return out


def render_report(
    base_proven: float,
    best: tuple[RunConfig, Score],
    trials: list[Trial],
    spent: float,
    *,
    objective: str = "crafted",
    select: str = "lower-bound",
) -> str:
    config, score = best
    scored = "crafted exploits" if objective == "crafted" else "challenges solved"
    lines = [
        f"# Optimizer run — {datetime.now(UTC):%Y-%m-%d %H:%M UTC}",
        "",
        f"Trials: {len(trials)} · proven before (base): {base_proven:g} · "
        f"proven after (best): {score.proven:g}",
        f"Best instruction: {config.instruction}",
        "",
        f"Scored on {scored} per run; winner picked by {select}. Every count below is that "
        "objective, so it can be read beside the benchmark's own column of the same name.",
        "",
        "| # | Variant | Proven | Unproven | Wasted requests | Cost (USD) |",
        "|--:|---|--:|--:|--:|--:|",
    ]
    for i, t in enumerate(trials, 1):
        label = t.label
        if t.skipped:
            label = f"{t.label} (skipped)"
        elif t.degraded:
            label = f"{t.label} (model failed, not counted)"
        waste = f"{t.wasted}/{t.attempts}" if t.attempts else "—"
        lines.append(f"| {i} | {label} | {t.proven} | {t.leads} | {waste} | {t.cost_usd:.4f} |")
    candidates = _by_candidate(trials)
    if len(candidates) < len([t for t in trials if not (t.skipped or t.degraded)]):
        lines += ["", "By variant (means over repeats):", ""]
        lines += [
            f"- {label}: {proven:.1f} proven, {waste:.1f}/{tried:.1f} wasted over {n} run(s)"
            for label, n, proven, waste, tried in candidates
        ]
    lines += [
        "",
        "Wasted requests are those spent on payloads the frozen dataset records as never "
        "having landed — the sensitive half of the measurement where proven is saturated.",
        "",
        f"**Total measured model cost: ${spent:.4f}.**",
    ]
    return "\n".join(lines) + "\n"


def build_optimizer(args: argparse.Namespace, refinements: list[str], base: str) -> Optimizer:
    """The optimizer to drive. TextualOptimizer is the default; reflective is the feedback-
    driven path that reads what each run missed (and, live, the model's own reflection).

    ``base`` is the starting instruction both optimizers refine from — ``DEFAULT_BASE`` normally,
    or the contents of ``--instruction-file`` (e.g. an instruction trained on an off-target app,
    to measure on the held-out one).
    """
    if args.optimizer == "reflective":
        return ReflectiveOptimizer(
            base,
            max_variants=len(refinements),
            cost_penalty=args.cost_penalty,
            proposer=dspy_proposer,
        )
    return TextualOptimizer(base, refinements, cost_penalty=args.cost_penalty)


def base_instruction(path: Path | None) -> str:
    """The starting instruction: ``--instruction-file`` when given, else the built-in default.

    This is how an instruction trained on an off-target app is carried to the held-out target:
    the training run writes it with ``--save-instruction``, and the scoring run reads it here.
    """
    if path is None:
        return DEFAULT_BASE
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ScopeError(f"cannot read --instruction-file {path}: {exc}") from exc
    if not text:
        raise ScopeError(f"--instruction-file {path} is empty")
    return text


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


def holdout_families(chosen: Sequence[str]) -> list[str]:
    """The families to hold out, with ``none`` meaning the deliberate no-holdout setting.

    ``--demos`` requires a ``--holdout``, because demos mined from a target's own proven
    payloads with nothing held back are simply that target's answers pasted into the prompt.
    ``--holdout none`` still allows it — it just has to be asked for by name.
    """
    return [f for f in chosen if f != NO_HOLDOUT]


def mine_demos(holdout_families: Sequence[str]) -> traces.Snapshot | None:
    """Mine the runs logged here into a frozen dataset, holding whole families out.

    Demos come from the train side only, so a held-out family is a part of the target the model
    is handed no answers for — the difference between a demo set that transfers and one that
    pastes in the catalog. ``None`` when nothing has been logged yet.
    """
    runs = traces.load_traces(RUNS_DIR)
    signatures = traces.aggregate(runs)
    if not signatures:
        return None
    dataset = traces.build_dataset(signatures, holdout_families)
    return traces.snapshot(dataset, signatures, runs=len({t.run for t in runs}))


def demo_dataset(holdout_families: Sequence[str], path: Path | None) -> traces.Snapshot | None:
    """The dataset for this run: a frozen snapshot if one exists, else mine and freeze one.

    Mining on demand re-reads a directory that every trial adds to, so two arms of the same
    comparison get different demos — measured here as 43 signatures growing to 57 across one
    afternoon. With ``path`` the first run writes the snapshot and every later run reuses it
    byte for byte, which is what makes an A/B an A/B.
    """
    if path is not None and path.exists():
        snap = traces.load_snapshot(path)
        say(f"using frozen demo dataset {path}:\n{traces.render_snapshot(snap)}")
        return snap
    mined = mine_demos(holdout_families)
    if mined is None:
        say("no logged attack traces to mine; running without demos")
        return None
    if path is not None:
        traces.save_snapshot(mined, path)
        say(f"froze demo dataset to {path}:\n{traces.render_snapshot(mined)}")
    else:
        say(f"mined demos from logged runs:\n{traces.render_snapshot(mined)}")
        say("    note: not frozen — pass --demos-file to pin this dataset for later arms")
    return mined


def select_board(
    board: str,
    *,
    port: int | None = None,
    bind: str | None = None,
    host: str | None = None,
) -> Scoreboard:
    """The scoreboard to score against.

    Juice Shop's own challenge record by default; WebGoat's own per-user solved record
    (``webgoat``), the second, unseen target that measures generality; or the off-target
    training oracle that scores by what the agent's run says the target acted on (``landed``),
    for a practice app like DVWA that publishes no solved record.

    ``port``, ``bind`` and ``host`` override where the fresh Juice Shop is published and where
    its challenge record is read, the way a bench config's ``juice_port``, ``juice_bind`` and
    ``juice_host`` do. Each defaults to the lab's own value, so a run that passes none behaves
    exactly as before. They are what makes this usable on Docker Desktop, which cannot publish
    on the bridge gateway the lab binds to by default.
    """
    if board == "landed":
        return LandedBoard(RUNS_DIR)
    if board == "webgoat":
        # Blind: no seeded account. WebGoat reads the newest run's findings here to learn which
        # account the agent registered for itself, so the run stays URL-only like Juice Shop.
        return WebGoat(runs_dir=RUNS_DIR)
    shop = JuiceShop()
    return replace(
        shop,
        port=shop.port if port is None else port,
        bind=bind or shop.bind,
        host=host or shop.host,
    )


def tune(args: argparse.Namespace) -> tuple[int, str]:
    refinements = list(DEFAULT_REFINEMENTS)
    steps = args.steps if args.steps is not None else 1 + len(refinements)
    base = base_instruction(args.instruction_file)
    optimizer = build_optimizer(args, refinements, base)
    live = not args.mock
    catalog = args.catalog != "off"
    # Reflection (the live DSPy optimizer path) only helps an optimizer that reads the proposal,
    # so it is enabled for the reflective optimizer on a live run, or forced with --reflect.
    reflect = args.reflect or (args.optimizer == "reflective" and live)

    if args.dry_run:
        say(f"would run {steps} candidate(s) x {args.repeats} repeat(s) against {args.target}")
        say(
            f"  objective={args.objective} select={args.select} "
            f"breadth-floor={'off' if args.no_breadth_floor else 'on'}\n"
            f"  optimizer={args.optimizer} board={args.board} catalog={'on' if catalog else 'off'} "
            f"credit={args.credit} reason={args.reason} reflect={'on' if reflect else 'off'} "
            f"demos={'on' if args.demos else 'off'}"
            + (f" holdout={','.join(args.holdout)}" if args.demos else "")
        )
        if args.instruction_file:
            say(f"  base instruction from {args.instruction_file}")
        if args.save_instruction:
            say(f"  would save the best instruction to {args.save_instruction}")
        return 0, ""

    _, key, _ = model_settings()
    baseline = key_spent(key) if live else None
    if live and baseline is None:
        say("warning: could not read the key's spend; relying on the per-run gateway cap only")

    demos, dead = "", frozenset[tuple[str, str]]()
    if args.demos:
        families = holdout_families(args.holdout)
        if not families:
            say(
                "warning: --holdout none — the demos cover every family, so a gain here cannot "
                "be told apart from overfitting to this target"
            )
        snap = demo_dataset(families, args.demos_file)
        if snap is not None:
            demos, dead = json.dumps(snap.demos), frozenset(snap.dead)

    lab = select_board(args.board, port=args.juice_port, bind=args.juice_bind, host=args.juice_host)
    floor: frozenset[str] = frozenset()
    if args.credit == "beyond-catalog" and catalog and isinstance(lab, JuiceShop):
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
        objective=args.objective,
        floor_keys=floor,
        reason=args.reason,
        reflect=reflect,
        demos=demos,
        dead=dead,
        optimizer=optimizer,
    )
    best = optimize(
        optimizer,
        tuner.run_once,
        steps,
        repeats=args.repeats,
        select=args.select,
        breadth_floor=not args.no_breadth_floor,
        cost_penalty=args.cost_penalty,
    )
    if args.save_instruction is not None:
        # The learned instruction, to carry to another (held-out) target. Written even for a
        # degraded best so the file always reflects the run, and said so the path is not a guess.
        args.save_instruction.write_text(best[0].instruction + "\n", encoding="utf-8")
        say(f"saved the best instruction to {args.save_instruction}")
    # The authoritative total is the gateway's own per-run figure, summed as trials ran; it is
    # immediate and exact. The account meter is only read as an after-the-fact cross-check.
    spent = tuner.spent_gateway
    if live and baseline is not None and (final := key_spent(key)) is not None:
        say(f"key meter delta: ${max(0.0, final - baseline):.4f} (settles higher; lags)")
    report = render_report(
        _base_mean(tuner.trials),
        best,
        tuner.trials,
        spent,
        objective=args.objective,
        select=args.select,
    )
    return 0, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness.tune", description=__doc__)
    parser.add_argument("--scope", type=Path, default=Path("scope-bench-active.json"))
    parser.add_argument("--target", default="http://juice.test:3001")
    parser.add_argument("--model", default="openrouter/openai/gpt-4o-mini")
    parser.add_argument("--steps", type=int, help="candidates to try (default: base + each hint)")
    parser.add_argument(
        "--repeats",
        type=int,
        default=6,
        # Three repeats put a candidate's mean within noise of the base's: the first tuned
        # instruction won on 3/5/6 against 3/3/3 and then measured below the base over 20 runs.
        # Six is the smallest count at which the lower-bound rule has a spread worth trusting.
        help="runs per candidate (default 6); fewer makes the winner a coin toss",
    )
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
        "--board",
        choices=("challenges", "landed", "webgoat"),
        default="challenges",
        help="how to score: Juice Shop's challenge record (default); 'webgoat' — WebGoat's own "
        "per-user solved record, the unseen generality target; or 'landed' — the off-target "
        "training oracle for a practice app (e.g. DVWA) with no solved-record API",
    )
    parser.add_argument(
        "--instruction-file",
        type=Path,
        metavar="PATH",
        help="start from this instruction instead of the built-in default (e.g. one trained on "
        "an off-target app with --save-instruction, to measure on the held-out target)",
    )
    parser.add_argument(
        "--save-instruction",
        type=Path,
        metavar="PATH",
        help="write the best instruction here after optimizing, to carry to another target",
    )
    parser.add_argument(
        "--credit",
        choices=("all", "beyond-catalog"),
        default="all",
        help="beyond-catalog credits only challenges past the measured catalog floor",
    )
    parser.add_argument(
        "--objective",
        choices=("crafted", "proven"),
        default="crafted",
        help="what a trial is scored on: challenges solved by a crafted exploit (default, the "
        "figure the benchmark reports), or every challenge solved including page visits",
    )
    parser.add_argument(
        "--select",
        choices=SELECTION_RULES,
        default="lower-bound",
        help="how the winner is picked from a candidate's repeats: lower-bound (default, the "
        "mean less a standard error, so a win must beat its own noise), mean (rank on the mean "
        "alone), or holdout (learn from the first half of the repeats, rank on the second)",
    )
    parser.add_argument(
        "--no-breadth-floor",
        action="store_true",
        help="allow a winner that covers fewer attack families than the base instruction "
        "(by default a candidate that narrows onto one surface is not crowned)",
    )
    parser.add_argument(
        "--reason",
        choices=("predict", "react", "memory"),
        default="predict",
        help="single-shot Predict (default), a flat dspy.ReAct HTTP tool loop ('react'), or that "
        "loop with a persistent findings store, chaining and a planning pass ('memory')",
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
        help="attack family to hold out of the demos (repeatable, required with --demos), "
        "e.g. ftp-backup; 'none' asks for no holdout on purpose",
    )
    parser.add_argument(
        "--demos-file",
        type=Path,
        metavar="PATH",
        help="freeze the mined dataset here and reuse it, so arms share one dataset",
    )
    parser.add_argument(
        "--juice-port",
        type=int,
        metavar="PORT",
        help="host port the fresh Juice Shop is published on (default: the lab's own)",
    )
    parser.add_argument(
        "--juice-bind",
        metavar="ADDRESS",
        help="address that port is published on; 127.0.0.1 on Docker Desktop, which cannot "
        "publish on the bridge gateway the lab uses by default",
    )
    parser.add_argument(
        "--juice-host",
        metavar="ADDRESS",
        help="address the harness reads the challenge record at (set it with --juice-bind)",
    )
    parser.add_argument("--mock", action="store_true", help="no model call, no spend")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    parser.add_argument("--budget-usd", type=float, default=0.25)
    parser.add_argument("--margin-usd", type=float, default=0.05)
    parser.add_argument("--min-trial-usd", type=float, default=0.001)
    parser.add_argument("--cost-penalty", type=float, default=0.0)
    parser.add_argument("--out", type=Path, help="write the report here as well as to stdout")
    args = parser.parse_args(argv)
    if args.demos and not args.holdout:
        parser.error(
            "--demos needs --holdout FAMILY (e.g. --holdout ftp-backup): with nothing held "
            "back the demos are this target's own answers pasted into the prompt, and a gain "
            "cannot be told apart from overfitting. Use --holdout none to ask for that anyway."
        )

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
