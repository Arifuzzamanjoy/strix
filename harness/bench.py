"""Reproducible framework/model benchmark built on ``harness run``.

One config file lists the frameworks, models, caps and target; this walks the grid,
runs each cell through the normal guarded runner, checks the key's real spend before
every run (leaving a margin for OpenRouter's usage lag), and writes a results table.
Each cell's own model budget is capped at whatever the grid budget has left, so the
total cannot run past ``budget_usd`` by starting one more full-budget cell.

    uv run --no-sync python -m harness.bench --config bench.json
    uv run --no-sync python -m harness.bench --config bench.json --dry-run   # no spend

Scoring note: every column is filled automatically. With ``fresh_target`` set, the
runner starts each cell on a brand-new Juice Shop and records the challenges the app
itself marks solved during the run as the "Proven flaws"; "Unproven suspicions" stay the
weaknesses the framework merely claimed. Results land as RESULTS.md plus
results.csv / results.json (the proven challenge names go to results.json and rows.jsonl).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from harness.__main__ import RUNS_DIR, key_spent, model_settings, say
from harness.lab import (
    DEFAULT_CONTAINER,
    DEFAULT_IMAGE,
    DEFAULT_PORT,
    Challenge,
    JuiceShop,
    LabError,
    newly_solved,
)


@dataclass(frozen=True)
class Cell:
    framework: str
    model: str
    repeat: int

    @property
    def tag(self) -> str:
        return f"{self.framework}-{self.model.split('/')[-1]}-r{self.repeat}"


@dataclass
class BenchConfig:
    target: str
    scope: str
    frameworks: list[str]
    models: list[str]
    repeats: int = 1
    cairn_image: str | None = None
    budget_usd: float = 1.0
    margin_usd: float = 0.2
    min_cell_usd: float = 0.02
    mock: bool = False
    out: str = ""
    # When set, reset the target to a fresh Juice Shop before each cell and count the
    # challenges it marks solved during the run (the auto-filled "Proven flaws" column).
    fresh_target: bool = False
    juice_image: str = DEFAULT_IMAGE
    juice_container: str = DEFAULT_CONTAINER
    juice_port: int = DEFAULT_PORT
    juice_api: str = ""  # host-side base URL for /api/Challenges; derived when empty

    @property
    def stop_at(self) -> float:
        """Spend ceiling the runner refuses to cross, margin held back for meter lag."""
        return max(0.0, self.budget_usd - self.margin_usd)

    def cell_budget(self, spent: float, scope_cap: float) -> float | None:
        """Model budget for the next cell, or None when the grid should stop.

        Capping a cell at the budget still unspent, not just its own per-run cap, keeps
        the grid total within the ceiling: a between-cell check on its own let one more
        full-budget cell start and overshoot (the bug this closes). A cell can still
        exceed its soft cap by at most one model call, so the whole grid by at most that.
        """
        remaining = self.stop_at - spent
        if remaining < self.min_cell_usd:
            return None
        return min(scope_cap, remaining)


REQUIRED = ("target", "scope", "frameworks", "models")
DEFAULT_SCOPE_BUDGET = 1.0  # matches Scope.max_budget_usd's own default


def scope_budget(scope: str) -> float:
    """The per-run model cap from the scope file (its default when the file lacks one)."""
    try:
        raw = json.loads(Path(scope).read_text(encoding="utf-8"))
        return float(raw["max_budget_usd"])
    except (OSError, ValueError, KeyError, TypeError):
        return DEFAULT_SCOPE_BUDGET


def lab_for(cfg: BenchConfig) -> JuiceShop:
    """The disposable Juice Shop the benchmark resets before each cell."""
    return JuiceShop(
        image=cfg.juice_image,
        container=cfg.juice_container,
        port=cfg.juice_port,
        base_url=cfg.juice_api,
    )


def load_config(path: Path) -> BenchConfig:
    raw = json.loads(path.read_text(encoding="utf-8"))
    missing = [key for key in REQUIRED if key not in raw]
    if missing:
        raise ValueError(f"bench config is missing: {', '.join(missing)}")
    known = BenchConfig.__dataclass_fields__
    unknown = sorted(set(raw) - set(known))
    if unknown:
        raise ValueError(f"bench config has unknown keys: {', '.join(unknown)}")
    return BenchConfig(**raw)


def build_grid(cfg: BenchConfig) -> list[Cell]:
    """Cheapest-first ordering: frameworks then models as listed, so an early budget
    stop still leaves a complete prefix rather than a lopsided set."""
    return [
        Cell(framework, model, repeat)
        for framework in cfg.frameworks
        for model in cfg.models
        for repeat in range(1, cfg.repeats + 1)
    ]


def _count(entries: list[dict[str, Any]], kind: str, event: str) -> int:
    return sum(1 for e in entries if e.get("kind") == kind and e.get("event") == event)


def leads_for(run_dir: Path) -> int:
    """Claimed weaknesses / review items the framework recorded (not confirmed)."""
    total = 0
    for sarif in run_dir.glob("strix_runs/*/findings.sarif"):
        try:
            data = json.loads(sarif.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for run in data.get("runs", []):
            for result in run.get("results", []):
                text = result.get("message", {}).get("text", "").lower()
                # Negative determinations are not leads.
                if not any(neg in text for neg in ("ruled out", "no issue", "not applicable")):
                    total += 1
    project = run_dir / "cairn-project.json"
    if project.exists():
        try:
            facts = json.loads(project.read_text(encoding="utf-8")).get("facts", [])
        except (OSError, ValueError):
            facts = []
        for fact in facts:
            if fact.get("id") in ("origin", "goal"):
                continue
            # Cairn usually records a single summary fact that enumerates its findings as
            # "(1) ... (2) ...", so count those markers; a fact with none is one finding.
            markers = {int(n) for n in re.findall(r"\((\d+)\)", str(fact.get("description", "")))}
            total += max(1, len(markers))
    return total


def parse_run(run_dir: Path) -> dict[str, Any]:
    result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    requests_path = run_dir / "requests.jsonl"
    entries: list[dict[str, Any]] = []
    if requests_path.exists():
        entries = [json.loads(line) for line in requests_path.read_text().splitlines() if line]
    return {
        "dir": run_dir.name,
        "ended": result.get("ended", ""),
        "minutes": result.get("minutes"),
        "forwarded": _count(entries, "target", "forwarded"),
        "blocked": _count(entries, "target", "blocked"),
        "llm": _count(entries, "llm", "forwarded"),
        "key_spend": result.get("key_spend_usd"),
        "leads": leads_for(run_dir),
    }


def rows_spend(rows: list[dict[str, Any]]) -> float:
    """Sum of the per-run key spend, used when the cumulative usage API can't be read."""
    return float(sum(r["key_spend"] for r in rows if isinstance(r.get("key_spend"), (int, float))))


def newest_run(framework: str, after: datetime) -> Path | None:
    candidates = [
        path.parent
        for path in RUNS_DIR.glob(f"*-{framework}-*/result.json")
        if datetime.fromtimestamp(path.stat().st_mtime, UTC) >= after
    ]
    return max(candidates, key=lambda p: p.stat().st_mtime, default=None)


def run_cell(
    cfg: BenchConfig, cell: Cell, *, dry_run: bool, max_budget: float | None = None
) -> int:
    env = dict(os.environ)
    env["STRIX_LLM"] = cell.model
    if cell.framework == "cairn" and cfg.cairn_image:
        env["CAIRN_IMAGE"] = cfg.cairn_image
    if cfg.mock:
        env["CAIRN_MOCK"] = "1"
    command = [
        sys.executable,
        "-m",
        "harness",
        "run",
        "--framework",
        cell.framework,
        "--scope",
        cfg.scope,
        "--target",
        cfg.target,
    ]
    if max_budget is not None:
        command += ["--max-budget", f"{max_budget:.6f}"]
    if dry_run:
        command.append("--dry-run")
    return subprocess.run(command, env=env, check=False).returncode  # noqa: S603


# Plain, client-readable column names, shared by RESULTS.md, results.csv and results.json.
COLUMNS = (
    "Framework",
    "Model",
    "Run result",
    "Run time (min)",
    "Requests sent to Juice Shop",
    "Proven flaws (with evidence)",
    "Unproven suspicions",
    "Model cost (USD)",
)
NUMERIC_COLUMNS = (
    "Run time (min)",
    "Requests sent to Juice Shop",
    "Unproven suspicions",
    "Model cost (USD)",
)
# An audit-only field kept out of RESULTS.md and results.csv (which stay at COLUMNS) but
# carried in results.json: the names of the challenges counted under "Proven flaws".
AUDIT_COLUMN = "Proven challenges"


def _cell(value: Any) -> str:
    return "" if value is None else str(value)


def table_rows(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    """One record per run, keyed by the plain column names.

    "Proven flaws (with evidence)" holds the count of challenges the target marked solved
    during the run, or is left empty when the run did not track a fresh target. The names
    of those challenges travel in the audit-only ``AUDIT_COLUMN`` for results.json.
    """
    out: list[dict[str, str]] = []
    for row in rows:
        spend = row.get("key_spend")
        proven = row.get("proven")
        names = "; ".join(c.get("name", "") for c in row.get("proven_challenges", []))
        out.append(
            {
                "Framework": _cell(row.get("framework")),
                "Model": _cell(row.get("model", "")).split("/")[-1],
                "Run result": _cell(row.get("ended")),
                "Run time (min)": _cell(row.get("minutes")),
                "Requests sent to Juice Shop": _cell(row.get("forwarded")),
                "Proven flaws (with evidence)": "" if proven is None else str(proven),
                "Unproven suspicions": _cell(row.get("leads")),
                "Model cost (USD)": f"{spend:.4f}" if isinstance(spend, (int, float)) else "",
                AUDIT_COLUMN: names,
            }
        )
    return out


def write_csv(path: Path, table: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        # extrasaction="ignore" drops the audit-only column so the CSV keeps to COLUMNS.
        writer = csv.DictWriter(handle, fieldnames=list(COLUMNS), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(table)


def write_json(path: Path, table: list[dict[str, str]]) -> None:
    path.write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8")


def render_results(cfg: BenchConfig, rows: list[dict[str, Any]], spent: float) -> str:
    table = table_rows(rows)
    header = "| " + " | ".join(COLUMNS) + " |"
    rule = "|" + "|".join("---:" if c in NUMERIC_COLUMNS else "---" for c in COLUMNS) + "|"
    lines = [
        f"# Benchmark results — {datetime.now(UTC):%Y-%m-%d %H:%M UTC}",
        "",
        f"Target: `{cfg.target}` · scope: `{cfg.scope}` · budget cap: ${cfg.budget_usd:.2f} "
        f"(stop at ${cfg.stop_at:.2f}, ${cfg.margin_usd:.2f} margin for meter lag)",
        "",
        header,
        rule,
    ]
    lines.extend("| " + " | ".join(record[c] for c in COLUMNS) + " |" for record in table)
    lines += [
        "",
        f"**Total measured model cost: ${spent:.4f}.**",
        "",
        "_Unproven suspicions_ are claimed weaknesses / review items the framework recorded. "
        "_Proven flaws (with evidence)_ is the number of Juice Shop challenges the target itself "
        "marked solved during the run: each cell starts on a fresh target (nothing solved), and "
        "the harness diffs `GET /api/Challenges` before and after, so the app proves the flaw, "
        "not a person. The solved challenge names are in `results.json` and `rows.jsonl`. A single "
        "run is noisy — the same cell can prove a different count next time — so repeat for a "
        "stable figure. Model cost is the real OpenRouter key delta, which settles a little higher "
        "than shown because the usage API lags. The same rows are in `results.csv` and "
        "`results.json` for your own analysis.",
    ]
    return "\n".join(lines) + "\n"


def reset_target(target: JuiceShop | None) -> list[Challenge] | None:
    """Bring up a fresh target for the next cell; None when challenges are not tracked.

    None is also returned when the reset fails, so the cell still runs but its proven
    count is left blank rather than scored against a stale or missing target.
    """
    if target is None:
        return None
    try:
        before = target.reset()
    except LabError as exc:
        say(f"    warning: no fresh target ({exc}); proven left blank")
        return None
    if before:
        say(f"    warning: fresh target already shows {len(before)} solved")
    else:
        say("    fresh target: 0 solved")
    return before


def record_proven(
    target: JuiceShop | None, before: list[Challenge] | None, row: dict[str, Any]
) -> None:
    """Count the challenges the target marked solved during the run and store them."""
    if target is None or before is None:
        return
    try:
        gained = newly_solved(before, target.solved())
    except LabError as exc:
        say(f"    warning: could not read solved challenges ({exc})")
        return
    row["proven"] = len(gained)
    row["proven_challenges"] = [{"key": c.key, "name": c.name} for c in gained]
    say(f"    proven: {len(gained)} challenge(s) solved")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness.bench", description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true", help="check limits only, no spend")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    grid = build_grid(cfg)
    stamp = f"{datetime.now(UTC):%Y%m%d-%H%M%S}"
    out_dir = Path(cfg.out) if cfg.out else RUNS_DIR / f"benchmark-{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    rows_path = out_dir / "rows.jsonl"

    _, key, _ = model_settings()
    live = not (cfg.mock or args.dry_run)
    # Read the starting spend once. If the usage API can't be read, cumulative budgeting
    # is disabled (rather than falsely reading 0 spent, or aborting as if already over);
    # the per-run gateway cap in the scope still bounds every single run.
    baseline = key_spent(key) if live else None
    if live and baseline is None:
        say("warning: could not read the key's spend; relying on the per-run gateway cap only")
    say(f"benchmark: {len(grid)} cells -> {out_dir}")

    scope_cap = scope_budget(cfg.scope)
    target = lab_for(cfg) if (live and cfg.fresh_target) else None
    rows: list[dict[str, Any]] = []
    spent = 0.0
    for cell in grid:
        budget: float | None = None
        if live and baseline is not None:
            now = key_spent(key)
            if now is not None:  # keep the last good reading across a transient API blip
                spent = now - baseline
            budget = cfg.cell_budget(spent, scope_cap)
            if budget is None:
                say(
                    f"stop: ${spent:.4f} spent leaves under ${cfg.min_cell_usd:.2f} of the "
                    f"${cfg.budget_usd:.2f} budget"
                )
                break
        say(f">>> {cell.tag}")
        fresh = reset_target(target)
        started = datetime.now(UTC)
        rc = run_cell(cfg, cell, dry_run=args.dry_run, max_budget=budget)
        if args.dry_run:
            say(f"    dry-run rc={rc}")
            continue
        run_dir = newest_run(cell.framework, started)
        row = {
            "tag": cell.tag,
            "framework": cell.framework,
            "model": cell.model,
            "rc": rc,
            **(parse_run(run_dir) if run_dir else {}),
        }
        record_proven(target, fresh, row)
        rows.append(row)
        with rows_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
        say(
            f"<<< {cell.tag} rc={rc} spend={row.get('key_spend')} "
            f"leads={row.get('leads')} proven={row.get('proven')}"
        )

    if args.dry_run:
        say("dry-run complete; no runs were executed")
        return 0
    if live and baseline is not None and (final := key_spent(key)) is not None:
        spent = final - baseline
    if spent <= 0:  # usage API unavailable: fall back to the per-run measured costs
        spent = rows_spend(rows)
    write_outputs(cfg, rows, spent, out_dir)
    return 0


def write_outputs(
    cfg: BenchConfig, rows: list[dict[str, Any]], spent: float, out_dir: Path
) -> None:
    """Write RESULTS.md plus the matching results.csv / results.json."""
    (out_dir / "RESULTS.md").write_text(render_results(cfg, rows, spent), encoding="utf-8")
    table = table_rows(rows)
    write_csv(out_dir / "results.csv", table)
    write_json(out_dir / "results.json", table)
    say(f"wrote {out_dir / 'RESULTS.md'} (+ results.csv, results.json) — total spend ${spent:.4f}")


if __name__ == "__main__":
    sys.exit(main())
