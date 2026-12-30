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
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from harness.__main__ import RUNS_DIR, STATE_DIR, key_spent, model_settings, say
from harness.lab import (
    DEFAULT_CONTAINER,
    DEFAULT_HOST,
    DEFAULT_IMAGE,
    DEFAULT_PORT,
    Challenge,
    JuiceShop,
    LabError,
    Scoreboard,
    is_page_visit,
    newly_solved,
)
from harness.scope import HourLedger, ScopeError, load_scope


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
    # DSPy's exploit catalog. On (the default) the agent sends a hand-written list of Juice Shop
    # attacks that are known to land, so its proven count is a deterministic floor the model
    # does not move. Off scores the model's own attack choices instead. It was only ever settable
    # through the DSPY_CATALOG environment variable, which left no trace in the results, so a
    # catalog-off grid and a catalog-on grid wrote indistinguishable tables; as a config field it
    # is recorded against every row and in environment.json.
    dspy_catalog: bool = True
    # When set, reset the target to a fresh Juice Shop before each cell and count the
    # challenges it marks solved during the run (the auto-filled "Proven flaws" column).
    fresh_target: bool = False
    juice_image: str = DEFAULT_IMAGE
    juice_container: str = DEFAULT_CONTAINER
    juice_port: int = DEFAULT_PORT
    juice_api: str = ""  # host-side base URL for /api/Challenges; derived when empty
    # Address the target's port is published on, and the address the scorer reads it at.
    # They default to Docker's bridge gateway, which is right on a plain Linux daemon. Docker
    # Desktop (including WSL2) cannot publish on the bridge gateway and resolves
    # host.docker.internal to its own address instead, where a loopback-published port *is*
    # reachable from containers; set both to 127.0.0.1 there rather than patching the harness.
    juice_bind: str = DEFAULT_HOST
    juice_host: str = DEFAULT_HOST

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


# How long to wait for OpenRouter's usage meter to stop moving before recording the grid
# total, and how often to re-read it. The meter lags, so the last run's cost usually
# lands a few seconds after the run itself ends.
SETTLE_TIMEOUT = 90.0
SETTLE_INTERVAL = 5.0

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


def hour_ledger(scope: str) -> dict[str, Any]:
    """What the engagement's hour ledger holds, empty when the scope file cannot be read.

    ``max_hours_total`` is spent across every run of an engagement and the ledger behind it is
    never reset, so it carries over between grids. Recording it beside the results is what lets
    a reader tell a grid that ran with the full clock from one that did not.
    """
    try:
        loaded = load_scope(Path(scope))
    except ScopeError:
        return {}
    used = HourLedger(STATE_DIR, loaded.engagement).used_hours()
    return {
        "engagement": loaded.engagement,
        "used_hours": round(used, 4),
        "hours_left": round(loaded.max_hours_total - used, 4),
        "max_hours_total": loaded.max_hours_total,
        "max_hours_per_run": loaded.max_hours_per_run,
        "ledger": str(STATE_DIR / f"{loaded.engagement}.hours.json"),
    }


def hour_warning(ledger: dict[str, Any], cells: int) -> str:
    """Why this grid would not give every cell the same clock, if it would not.

    Once the hours left fall below ``max_hours_per_run`` the runner does not fail: ``deadline``
    quietly returns an earlier stop, so the cell gets a shorter run than the ones before it. The
    grid walks frameworks in the order they are listed, so the shortening lands on whichever
    framework is listed last, which reads as that framework doing less rather than as having had
    less time. A line starting ``stop:`` means no cell could get its full clock.
    """
    if not ledger:
        return ""
    left, per_run = ledger["hours_left"], ledger["max_hours_per_run"]
    where = f"clear {ledger['ledger']} or raise max_hours_total"
    if left < per_run:
        return (
            f"stop: engagement {ledger['engagement']!r} has {left:.2f}h left of its "
            f"{ledger['max_hours_total']:g}h total, under the {per_run:g}h one run may take, "
            f"so every cell would be cut short; {where}"
        )
    if left < cells * per_run:
        return (
            f"warning: {left:.2f}h left of the {ledger['max_hours_total']:g}h total covers "
            f"{int(left / per_run)} of {cells} cells at the full {per_run:g}h. Later cells get "
            f"a shorter run, and the last framework listed loses the most; {where}"
        )
    return ""


def hour_check(scope: str, cells: int) -> bool:
    """Say what the engagement's hour ledger leaves, and whether this grid may run at all."""
    warning = hour_warning(hour_ledger(scope), cells)
    if warning:
        say(warning)
    return not warning.startswith("stop:")


def lab_for(cfg: BenchConfig) -> JuiceShop:
    """The disposable Juice Shop the benchmark resets before each cell."""
    return JuiceShop(
        image=cfg.juice_image,
        container=cfg.juice_container,
        port=cfg.juice_port,
        host=cfg.juice_host,
        bind=cfg.juice_bind,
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
        # The gateway's figure is this run's own model spend, measured per response as the
        # provider reports it; the key delta is the same money read off an account-wide meter
        # that lags, which reads as 0.0 for a cell too cheap or too quick for it to catch up.
        # Prefer the gateway's, fall back to the meter where no cost was reported.
        "key_spend": _run_spend(result),
        "key_spend_meter": result.get("key_spend_usd"),
        "gateway_spend": result.get("gateway_spend_usd"),
        # Each adapter counts its own claimed weaknesses into result.json; no per-framework
        # parsing lives here any more.
        "leads": result.get("leads"),
    }


def settled_key_spend(key: str, *, timeout: float = SETTLE_TIMEOUT) -> float | None:
    """The key's usage once OpenRouter's meter stops moving, or the last reading on timeout.

    The meter lags the calls that produced it by longer than a short run takes, so reading it
    the moment the grid ends under-reports the total - a cheap cell (one small model call) can
    even read as $0.0000 while the money was really spent. Polling until two consecutive
    readings agree lets the last run's cost land before it is recorded, so the reported total
    matches the key and a reproduced run reports the same number. Bounded, so a meter that
    never settles delays the summary by at most ``timeout`` rather than hanging the benchmark.
    """
    last = key_spent(key)
    if last is None:
        return None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(SETTLE_INTERVAL)
        current = key_spent(key)
        if current is None:
            return last
        if current == last:
            return current
        last = current
    return last


def _command(*args: str) -> str:
    """One line of output from a command, empty when it is unavailable or fails."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip().splitlines()[0] if done.returncode == 0 and done.stdout else ""


def _diff_hash() -> str:
    """sha256 of the uncommitted diff, empty when git cannot be read."""
    try:
        done = subprocess.run(
            ("git", "diff", "HEAD"),  # noqa: S607
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return hashlib.sha256(done.stdout).hexdigest() if done.returncode == 0 else ""


def image_digests(names: list[str]) -> dict[str, str]:
    """The repo digest (or local image id) of each image, so a rerun can tell them apart.

    A tag is not a version: `:latest` and even a pinned tag can be re-pushed, so results that
    only name a tag cannot be matched to the bits that produced them.
    """
    digests: dict[str, str] = {}
    for name in names:
        if not name:
            continue
        inspect = ("docker", "image", "inspect", name, "--format")
        digest = _command(*inspect, "{{index .RepoDigests 0}}")
        digests[name] = digest or _command(*inspect, "{{.Id}}")
    return digests


def environment_manifest(cfg: BenchConfig) -> dict[str, Any]:
    """What produced these results: code, images and host, recorded beside the table.

    Written for a reader reproducing the run later. A results table alone does not say which
    commit, which image or which daemon it came from, and every one of those changes the score.
    """
    commit = _command("git", "rev-parse", "HEAD")
    dirty = bool(_command("git", "status", "--porcelain"))
    return {
        "recorded": datetime.now(UTC).isoformat(timespec="seconds"),
        # A dirty tree cannot be reconstructed from the commit alone, so the uncommitted diff is
        # hashed as well: two runs reporting the same commit and the same diff really did run the
        # same code, and a reader can tell "dirty" from "dirty in the same way".
        "git": {"commit": commit, "dirty": dirty, "diff_sha256": _diff_hash() if dirty else ""},
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "docker": _command("docker", "version", "--format", "{{.Server.Version}}"),
        "uv": _command("uv", "--version"),
        # The engagement's spent hours, which decide how long a cell is allowed to run, and the
        # adapter settings that are read from the environment rather than from this config.
        "hours": hour_ledger(cfg.scope),
        "agent_env": {
            name: os.environ[name]
            for name in sorted(os.environ)
            if name.startswith(("DSPY_", "CAIRN_", "HARNESS_")) and not name.endswith("_KEY")
        },
        "images": image_digests(
            [
                cfg.juice_image,
                cfg.cairn_image or "",
                os.environ.get("DSPY_IMAGE", "strix-dspy-agent"),
            ]
        ),
        "config": asdict(cfg),
    }


def _run_spend(result: dict[str, Any]) -> float | None:
    """This run's model spend: the gateway's per-response figure, else the key's own delta."""
    gateway = result.get("gateway_spend_usd")
    if isinstance(gateway, (int, float)):
        return float(gateway)
    meter = result.get("key_spend_usd")
    return float(meter) if isinstance(meter, (int, float)) else None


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
    # Set either way, so an exported DSPY_CATALOG cannot quietly decide what the grid measured.
    env["DSPY_CATALOG"] = "1" if cfg.dspy_catalog else "0"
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
                # Runs that produced a proven figure at all. A cell whose run never wrote a
                # result (it was refused, or died before the record) still counts as a run, but
                # the means below divide by only the runs that have the number, so reporting one
                # count made the table say it averaged more runs than it did.
                "proven_runs": len(proven),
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


def _runs(summary: dict[str, Any]) -> str:
    """How many runs the means are over, saying so when that is fewer than the cell's runs."""
    attempted, scored = int(summary["runs"]), int(summary.get("proven_runs") or 0)
    return str(attempted) if scored in (0, attempted) else f"{scored} of {attempted}"


def summary_table(summary: list[dict[str, Any]]) -> list[dict[str, str]]:
    """One client-readable record per framework+model, keyed by ``SUMMARY_COLUMNS``."""
    out: list[dict[str, str]] = []
    for s in summary:
        tracked = s["proven_min"] is not None
        out.append(
            {
                "Framework": str(s["framework"]),
                "Model": str(s["model"]).split("/")[-1],
                "Runs": _runs(s),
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


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _catalog_line(cfg: BenchConfig) -> str:
    """What a dspy row's proven count is made of, said in the table rather than only in the docs.

    With the catalog on, the dspy agent sends a hand-written list of Juice Shop attacks that are
    known to land before the model does anything, so its proven count is a fixed floor for this
    one target and does not measure the model or the framework. A reader comparing that number
    with a framework that explored the app from nothing is not comparing like with like, and the
    table has to say so where the number is.
    """
    if "dspy" not in cfg.frameworks:
        return ""
    if cfg.dspy_catalog:
        return (
            "**The dspy row is not a discovery score.** Its agent carries a hand-written "
            "catalog of Juice Shop attacks that are known to land, sent before the model is "
            "asked anything, so its proven count is a fixed floor for this target rather than "
            'something the model or the framework found. Set `"dspy_catalog": false` to score '
            "the model's own attack choices instead."
        )
    return (
        'The dspy agent ran with `"dspy_catalog": false`, so its proven count comes from the '
        "model's own attack choices and not from the hand-written Juice Shop catalog."
    )


def render_results(cfg: BenchConfig, rows: list[dict[str, Any]], spent: float) -> str:
    table = summary_table(aggregate(rows))
    header = "| " + " | ".join(SUMMARY_COLUMNS) + " |"
    rule = "|" + "|".join("---:" if c in NUMERIC_SUMMARY else "---" for c in SUMMARY_COLUMNS) + "|"
    lines = [
        f"# Benchmark results, {datetime.now(UTC):%Y-%m-%d %H:%M UTC}",
        "",
        f"Target: `{cfg.target}` - scope: `{cfg.scope}` - budget cap: ${cfg.budget_usd:.2f} "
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
        "across them, so a single noisy run is not read as a score. _Runs_ reads `n of m` when "
        "the means are over fewer runs than the cell attempted. _Proven (mean)_ is the "
        "number of Juice Shop challenges the target itself marked solved (a fresh target per "
        "run, diffed over `GET /api/Challenges`); _of which page-visit_ is how many of those "
        "were solved by a plain visit/read rather than a crafted exploit. _Unproven_ is each "
        "framework's own count of what it claimed, measured a different way per framework, so "
        "it does not compare across rows. Every framework runs under the same model, "
        "budget and time from the shared scope (shown as Mode/Image here, in full per run in "
        "`rows.jsonl`, which also holds the solved challenge names). Model cost is measured at "
        "the gateway where the framework calls the model through it, and is otherwise the "
        "OpenRouter key delta, which settles a little higher than shown because the usage API "
        "lags.",
    ]
    if catalog := _catalog_line(cfg):
        lines += ["", catalog]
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
        say(f"    fresh target: 0 solved{_ceiling(target)}")
    return before


def _ceiling(target: Scoreboard | None) -> str:
    """How many challenges this target can actually mark solved, when it will say.

    The target ships more challenges than it enables: it turns some off when it detects a
    container and says so in ``disabledEnv``, while still listing them. Reporting the
    reachable ceiling keeps the proven counts from being read against a total that no agent
    could reach.
    """
    enablement = getattr(target, "enablement", None)
    if enablement is None:
        return ""
    try:
        enabled, total = enablement()
    except LabError:
        return ""
    return f" ({enabled} of {total} challenges solvable here)" if total else ""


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


def open_run_dir(cfg: BenchConfig, stamp: str, *, dry_run: bool = False) -> tuple[Path, Path]:
    """The directory this grid writes to, and an empty rows.jsonl inside it.

    A reused out_dir (an explicit cfg.out) may still hold rows.jsonl from an earlier run.
    RESULTS.md is rebuilt from this run's rows alone, so the detail record starts fresh too;
    otherwise rows.jsonl would mix old and new cells and disagree with RESULTS.md.

    A dry run creates and deletes nothing: it used to clear rows.jsonl before it had decided
    not to run anything, so checking a config with --dry-run threw away the results of the last
    real grid that wrote to the same ``out``. Note that a second *real* run still replaces the
    earlier rows, by the paragraph above; copy a grid's rows elsewhere if you want to keep them.
    """
    out_dir = Path(cfg.out) if cfg.out else RUNS_DIR / f"benchmark-{stamp}"
    rows_path = out_dir / "rows.jsonl"
    if dry_run:
        return out_dir, rows_path
    out_dir.mkdir(parents=True, exist_ok=True)
    rows_path.unlink(missing_ok=True)
    return out_dir, rows_path


def dry_run_exit(failures: int, cells: int) -> int:
    """The exit status of a dry run: non-zero when any cell failed its checks.

    A dry run that reports every cell as failed and still exits 0 is worse than no check at all,
    because a pre-flight built on that status reports ready for a grid that cannot run.
    """
    if failures:
        say(f"dry-run FAILED: {failures} of {cells} cells did not pass their checks")
        return 1
    say("dry-run complete; no runs were executed")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness.bench", description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true", help="check limits only, no spend")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    grid = build_grid(cfg)
    stamp = f"{datetime.now(UTC):%Y%m%d-%H%M%S}"
    out_dir, rows_path = open_run_dir(cfg, stamp, dry_run=args.dry_run)

    if not hour_check(cfg.scope, len(grid)):
        return 2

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
    dry_run_failures = 0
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
            dry_run_failures += 1 if rc else 0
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
            "dspy_catalog": cfg.dspy_catalog,
            "mode": settings["mode"],
            "max_requests": settings["max_requests"],
            "max_hours_per_run": settings["max_hours_per_run"],
            **(parse_run(run_dir) if run_dir else {}),
        }
        # Don't score a cell that never ran. A refused cell exits non-zero and leaves no run
        # directory; counting it as "0 proven" pulled the cell's mean down with a run that never
        # happened, although aggregate() says such runs are left out. A cell that started keeps
        # the count it earned, cut short or not, and so does one that exited 0.
        if rc == 0 or run_dir is not None:
            record_proven(target, fresh, row)
        persist_row(row, rows, rows_path)
        say(
            f"<<< {cell.tag} rc={rc} spend={row.get('key_spend')} "
            f"leads={row.get('leads')} proven={row.get('proven')}"
        )

    if args.dry_run:
        return dry_run_exit(dry_run_failures, len(grid))
    if live and baseline is not None and (final := settled_key_spend(key)) is not None:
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
    write_json(out_dir / "environment.json", environment_manifest(cfg))
    table = summary_table(aggregate(rows))
    write_csv(out_dir / "results.csv", table)
    write_json(out_dir / "results.json", table)
    say(f"wrote {out_dir / 'RESULTS.md'} (+ results.csv, results.json); total spend ${spent:.4f}")


if __name__ == "__main__":
    sys.exit(main())
