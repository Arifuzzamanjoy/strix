"""Reproducible framework/model benchmark built on ``harness run``.

One config file lists the frameworks, models, caps and target; this walks the grid,
runs each cell through the normal guarded runner, checks the key's real spend before
every run (leaving a margin for OpenRouter's usage lag), and writes a results table.

    uv run --no-sync python -m harness.bench --config bench.json
    uv run --no-sync python -m harness.bench --config bench.json --dry-run   # no spend

Scoring note: the measurable columns (status, minutes, requests, leads, cost) are
filled automatically. "Confirmed" findings still need a person to check each lead
against the target's known issues, so that column is left for manual review.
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
from typing import Any

from harness.__main__ import RUNS_DIR, key_spent, model_settings, say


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
    mock: bool = False
    out: str = ""

    @property
    def stop_at(self) -> float:
        """Spend ceiling the runner refuses to cross, margin held back for meter lag."""
        return max(0.0, self.budget_usd - self.margin_usd)


REQUIRED = ("target", "scope", "frameworks", "models")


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
        total += sum(1 for f in facts if f.get("id") not in ("origin", "goal"))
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


def newest_run(framework: str, after: datetime) -> Path | None:
    candidates = [
        path.parent
        for path in RUNS_DIR.glob(f"*-{framework}-*/result.json")
        if datetime.fromtimestamp(path.stat().st_mtime, UTC) >= after
    ]
    return max(candidates, key=lambda p: p.stat().st_mtime, default=None)


def run_cell(cfg: BenchConfig, cell: Cell, *, dry_run: bool) -> int:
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
    if dry_run:
        command.append("--dry-run")
    return subprocess.run(command, env=env, check=False).returncode  # noqa: S603


def render_results(cfg: BenchConfig, rows: list[dict[str, Any]], spent: float) -> str:
    lines = [
        f"# Benchmark results — {datetime.now(UTC):%Y-%m-%d %H:%M UTC}",
        "",
        f"Target: `{cfg.target}` · scope: `{cfg.scope}` · budget cap: ${cfg.budget_usd:.2f} "
        f"(stop at ${cfg.stop_at:.2f}, ${cfg.margin_usd:.2f} margin for meter lag)",
        "",
        "| Cell | Status | Min | Reqs→target | Blocked | Leads | Confirmed | Key spend |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        spend = f"${row['key_spend']:.4f}" if isinstance(row["key_spend"], (int, float)) else "—"
        lines.append(
            f"| {row['tag']} | {row['ended']} | {row['minutes']} | {row['forwarded']} | "
            f"{row['blocked']} | {row['leads']} | (manual) | {spend} |"
        )
    lines += [
        "",
        f"**Total measured key spend: ${spent:.4f}.**",
        "",
        "_Leads_ are claimed weaknesses / review items the framework recorded. _Confirmed_ is "
        "left blank on purpose: a person must check each lead against the target's known issues "
        "(for Juice Shop, `GET /api/Challenges`). Spend is the real OpenRouter key delta, which "
        "settles a little higher than shown because the usage API lags.",
    ]
    return "\n".join(lines) + "\n"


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
    baseline = 0.0 if (cfg.mock or args.dry_run) else (key_spent(key) or 0.0)
    say(f"benchmark: {len(grid)} cells -> {out_dir}")

    rows: list[dict[str, Any]] = []
    for cell in grid:
        if not (cfg.mock or args.dry_run):
            spent = (key_spent(key) or baseline) - baseline
            if spent >= cfg.stop_at:
                say(f"stop: spent ${spent:.4f} reached the ${cfg.stop_at:.2f} ceiling")
                break
        say(f">>> {cell.tag}")
        started = datetime.now(UTC)
        rc = run_cell(cfg, cell, dry_run=args.dry_run)
        if args.dry_run:
            say(f"    dry-run rc={rc}")
            continue
        run_dir = newest_run(cell.framework, started)
        row = {"tag": cell.tag, "rc": rc, **(parse_run(run_dir) if run_dir else {})}
        rows.append(row)
        with rows_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
        say(f"<<< {cell.tag} rc={rc} spend={row.get('key_spend')} leads={row.get('leads')}")

    if args.dry_run:
        say("dry-run complete; no runs were executed")
        return 0
    spent = (key_spent(key) or baseline) - baseline
    (out_dir / "RESULTS.md").write_text(render_results(cfg, rows, spent), encoding="utf-8")
    say(f"wrote {out_dir / 'RESULTS.md'} — total spend ${spent:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
