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
itself marks solved during the run as the proven flaws (split into crafted exploits and
plain page visits); the unproven count stays the weaknesses the framework merely claimed.
RESULTS.md / results.csv / results.json hold one row per framework+model cell, averaged
over its repeats with the min-max range; the per-run detail and the solved challenge names
go to rows.jsonl.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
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
    Scoreboard,
    is_page_visit,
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


def scope_settings(scope: str) -> dict[str, Any]:
    """The run limits recorded against every row, so each run's settings are auditable.

    They come from the one scope file the whole grid shares, which is what makes every
    framework run under the same mode, request cap and time limit.
    """
    try:
        raw = json.loads(Path(scope).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    return {
        "mode": raw.get("mode", "non-invasive"),
        "max_requests": raw.get("max_requests"),
        "max_hours_per_run": raw.get("max_hours_per_run"),
    }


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
        # Each adapter counts its own claimed weaknesses into result.json; no per-framework
        # parsing lives here any more.
        "leads": result.get("leads"),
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


# Plain, client-readable columns for the aggregated results table (RESULTS.md / results.csv /
# results.json). Repeats of one framework+model cell are averaged into a single row with the
# spread, so a single noisy run is never read as a score. The per-run detail (and the solved
# challenge names) stay in rows.jsonl.
SUMMARY_COLUMNS = (
    "Framework",
    "Model",
    "Runs",
    "Proven (mean)",
    "Proven (range)",
    "Of which page-visit (mean)",
    "Unproven (mean)",
    "Model cost (mean USD)",
    "Mode",
    "Image",
)
NUMERIC_SUMMARY = (
    "Runs",
    "Proven (mean)",
    "Of which page-visit (mean)",
    "Unproven (mean)",
    "Model cost (mean USD)",
)


def _numbers(group: list[dict[str, Any]], key: str) -> list[float]:
    return [
        v for r in group if isinstance((v := r.get(key)), (int, float)) and not isinstance(v, bool)
    ]


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _range(low: float | None, high: float | None) -> str:
    if low is None or high is None:
        return ""
    return str(int(low)) if low == high else f"{int(low)}-{int(high)}"


def aggregate(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Summarise each framework+model cell over its repeats, keeping first-seen order."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    order: list[tuple[str, str]] = []
    for row in rows:
        key = (str(row.get("framework", "")), str(row.get("model", "")))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(row)
    summary: list[dict[str, Any]] = []
    for key in order:
        group = groups[key]
        proven = _numbers(group, "proven")
        summary.append(
            {
                "framework": key[0],
                "model": key[1],
                "runs": len(group),
                "proven_mean": _mean(proven),
                "proven_min": min(proven) if proven else None,
                "proven_max": max(proven) if proven else None,
                "page_visit_mean": _mean(_numbers(group, "proven_page_visit")),
                "leads_mean": _mean(_numbers(group, "leads")),
                "cost_mean": _mean(_numbers(group, "key_spend")),
                "image": next((str(r["image"]) for r in group if r.get("image")), ""),
                "mode": next((str(r["mode"]) for r in group if r.get("mode")), ""),
            }
        )
    return summary


def summary_table(summary: list[dict[str, Any]]) -> list[dict[str, str]]:
    """One client-readable record per framework+model, keyed by ``SUMMARY_COLUMNS``."""
    out: list[dict[str, str]] = []
    for s in summary:
        tracked = s["proven_min"] is not None
        out.append(
            {
                "Framework": str(s["framework"]),
                "Model": str(s["model"]).split("/")[-1],
                "Runs": str(s["runs"]),
                "Proven (mean)": f"{s['proven_mean']:.1f}" if tracked else "",
                "Proven (range)": _range(s["proven_min"], s["proven_max"]),
                "Of which page-visit (mean)": f"{s['page_visit_mean']:.1f}" if tracked else "",
                "Unproven (mean)": f"{s['leads_mean']:.1f}",
                "Model cost (mean USD)": f"{s['cost_mean']:.4f}",
                "Mode": str(s["mode"]),
                "Image": str(s["image"]),
            }
        )
    return out


def write_csv(path: Path, table: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(SUMMARY_COLUMNS), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(table)


def write_json(path: Path, table: list[dict[str, str]]) -> None:
    path.write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8")


def render_results(cfg: BenchConfig, rows: list[dict[str, Any]], spent: float) -> str:
    table = summary_table(aggregate(rows))
    header = "| " + " | ".join(SUMMARY_COLUMNS) + " |"
    rule = "|" + "|".join("---:" if c in NUMERIC_SUMMARY else "---" for c in SUMMARY_COLUMNS) + "|"
    lines = [
        f"# Benchmark results — {datetime.now(UTC):%Y-%m-%d %H:%M UTC}",
        "",
        f"Target: `{cfg.target}` · scope: `{cfg.scope}` · budget cap: ${cfg.budget_usd:.2f} "
        f"(stop at ${cfg.stop_at:.2f}, ${cfg.margin_usd:.2f} margin for meter lag)",
        "",
        header,
        rule,
    ]
    lines.extend("| " + " | ".join(record[c] for c in SUMMARY_COLUMNS) + " |" for record in table)
    lines += [
        "",
        f"**Total measured model cost: ${spent:.4f}.**",
        "",
        "Each row averages the repeats of one framework+model cell; _(range)_ is the min-max "
        "across them, so a single noisy run is not read as a score. _Proven (mean)_ is the "
        "number of Juice Shop challenges the target itself marked solved (a fresh target per "
        "run, diffed over `GET /api/Challenges`); _of which page-visit_ is how many of those "
        "were solved by a plain visit/read rather than a crafted exploit. _Unproven_ are the "
        "weaknesses a framework merely claimed. Every framework runs under the same model, "
        "budget and time from the shared scope (shown as Mode/Image here, in full per run in "
        "`rows.jsonl`, which also holds the solved challenge names). Model cost is the real "
        "OpenRouter key delta, which settles a little higher than shown because the usage API "
        "lags.",
    ]
    return "\n".join(lines) + "\n"


def reset_target(target: Scoreboard | None) -> list[Challenge] | None:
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
    target: Scoreboard | None, before: list[Challenge] | None, row: dict[str, Any]
) -> None:
    """Count the challenges the target marked solved during the run and store them."""
    if target is None or before is None:
        return
    try:
        gained = newly_solved(before, target.solved())
    except LabError as exc:
        say(f"    warning: could not read solved challenges ({exc})")
        return
    visits = sum(1 for c in gained if is_page_visit(c))
    row["proven"] = len(gained)
    row["proven_page_visit"] = visits
    row["proven_exploit"] = len(gained) - visits
    row["proven_challenges"] = [
        {"key": c.key, "name": c.name, "page_visit": is_page_visit(c)} for c in gained
    ]
    say(f"    proven: {len(gained)} challenge(s) solved ({visits} by page visit)")


def persist_row(row: dict[str, Any], rows: list[dict[str, Any]], rows_path: Path) -> None:
    """Keep the row in memory and append it to rows.jsonl, the per-run detail record."""
    rows.append(row)
    with rows_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row) + "\n")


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
    # A reused out_dir (an explicit cfg.out) may still hold rows.jsonl from an earlier run.
    # RESULTS.md is rebuilt from this run's rows alone, so start the detail record fresh too;
    # otherwise rows.jsonl would mix old and new cells and disagree with RESULTS.md.
    rows_path.unlink(missing_ok=True)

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
    settings = scope_settings(cfg.scope)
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
            "repeat": cell.repeat,
            "rc": rc,
            # Settings recorded per run, so a row carries the model, image and caps it ran
            # under and the grid's uniformity is auditable from the results alone.
            "image": cfg.juice_image,
            "budget_usd": budget if budget is not None else scope_cap,
            "mode": settings["mode"],
            "max_requests": settings["max_requests"],
            "max_hours_per_run": settings["max_hours_per_run"],
            **(parse_run(run_dir) if run_dir else {}),
        }
        record_proven(target, fresh, row)
        persist_row(row, rows, rows_path)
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
    table = summary_table(aggregate(rows))
    write_csv(out_dir / "results.csv", table)
    write_json(out_dir / "results.json", table)
    say(f"wrote {out_dir / 'RESULTS.md'} (+ results.csv, results.json) — total spend ${spent:.4f}")


if __name__ == "__main__":
    sys.exit(main())
