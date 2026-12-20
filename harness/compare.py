"""Side-by-side view of several runs on the same target."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.units import mm
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from harness import evidence
from harness.frameworks.strix import stopped_at_budget
from strix.interface.viewer import report_pdf as pdf


if TYPE_CHECKING:
    from pathlib import Path


WORDS = re.compile(r"[a-z0-9]+")
STOP = {"in", "on", "the", "a", "of", "via", "and", "to", "for", "with", "at", "is"}
MAX_PATHS = 80


def load_run(run_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    result["evidence"] = evidence.for_run(run_dir)
    result["label"] = f"{result['framework']} / {result['model'].removeprefix('openrouter/')}"
    if result["ended"] == "finished" and any(
        stopped_at_budget(path.parent) for path in run_dir.glob("strix_runs/*/run.json")
    ):
        # Older runs recorded a budget stop as finished.
        result["ended"] = "budget cap reached"
    partial = result["ended"] != "finished" or result["requests"]["forwarded"] == 0
    result["coverage"] = "partial" if partial else "complete"
    return result


def _words(text: str) -> set[str]:
    return {word for word in WORDS.findall(text.lower()) if word not in STOP}


def _shown(value: Any) -> str:
    return "not reported" if value is None else str(value)


def group_findings(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Put findings that describe the same issue in one row."""
    groups: list[dict[str, Any]] = []
    for run in runs:
        for item in run["evidence"]:
            if item.kind != "interpretation" or not item.severity:
                continue
            cwe = str(item.refs.get("cwe", ""))
            for group in groups:
                same_place = item.endpoint and item.endpoint == group["endpoint"]
                if (same_place and cwe and cwe == group["cwe"]) or _similar(group, item):
                    break
            else:
                group = {"title": item.title, "endpoint": item.endpoint, "cwe": cwe, "by": {}}
                groups.append(group)
            group["by"].setdefault(run["run_id"], item)
    return groups


def _similar(group: dict[str, Any], item: evidence.Evidence) -> bool:
    left, right = _words(group["title"]), _words(item.title)
    return bool(left and right) and len(left & right) / len(left | right) >= 0.6


def requested(run: dict[str, Any]) -> dict[str, str]:
    """Path to the gateway's outcome, as measured."""
    seen: dict[str, str] = {}
    for item in run["evidence"]:
        if item.source == "gateway":
            outcome = str(item.refs.get("status") or item.refs.get("event"))
            seen.setdefault(f"{item.method} {item.endpoint}", outcome)
    return seen


def build(runs: list[dict[str, Any]], discovery: dict[str, Any] | None) -> dict[str, Any]:
    paths: dict[str, dict[str, str]] = defaultdict(dict)
    for run in runs:
        for path, outcome in requested(run).items():
            paths[path][run["run_id"]] = outcome
    groups = group_findings(runs)
    rows = []
    for group in groups:
        cells = {}
        for run in runs:
            item = group["by"].get(run["run_id"])
            if item is None:
                cells[run["run_id"]] = "not reported"
                continue
            hit = any(p.split(" ", 1)[1] == item.endpoint for p in requested(run))
            seen = "request seen" if hit else "no matching request"
            cells[run["run_id"]] = f"{item.severity} ({seen})" if item.endpoint else item.severity
        rows.append({"title": group["title"], "endpoint": group["endpoint"], "cells": cells})
    return {
        "runs": [{k: v for k, v in run.items() if k != "evidence"} for run in runs],
        "observed_paths": dict(sorted(paths.items())),
        "findings": rows,
        "discovery": discovery,
        "partial": any(run["coverage"] == "partial" for run in runs),
    }


def markdown(view: dict[str, Any]) -> str:
    runs = view["runs"]
    ids = [run["run_id"] for run in runs]
    out = ["# Side-by-side comparison", ""]
    if view["partial"]:
        out += ["**Partial coverage:** at least one run was cut short or reached nothing.", ""]
    out += ["## Runs (observed)", "", "| | " + " | ".join(r["label"] for r in runs) + " |"]
    out.append("|---" * (len(runs) + 1) + "|")
    for name, key in (
        ("Ended because", "ended"),
        ("Coverage", "coverage"),
        ("Minutes", "minutes"),
        ("Cost reported by framework (USD)", "cost_usd"),
        ("Spend on the key (USD)", "key_spend_usd"),
    ):
        out.append(f"| {name} | " + " | ".join(_shown(r.get(key)) for r in runs) + " |")
    for name in ("forwarded", "blocked", "failed"):
        out.append(
            f"| Requests {name} | " + " | ".join(str(r["requests"][name]) for r in runs) + " |"
        )
    if view["discovery"]:
        found = view["discovery"]
        out += ["", f"## Passive discovery for {found['domain']} (observed)", ""]
        out += [
            f"- {a['host']}: {', '.join(a['dns'].get('A', [])) or '-'}" for a in found["assets"]
        ]
    out += ["", "## Requests the gateway saw (observed)", ""]
    out += [
        "| Request | " + " | ".join(r["label"] for r in runs) + " |",
        "|---" * (len(runs) + 1) + "|",
    ]
    for path, outcome in list(view["observed_paths"].items())[:MAX_PATHS]:
        out.append(f"| `{path[:90]}` | " + " | ".join(outcome.get(i, "-") for i in ids) + " |")
    if len(view["observed_paths"]) > MAX_PATHS:
        out.append(f"\n{len(view['observed_paths']) - MAX_PATHS} more in the evidence files.")
    out += ["", "## Findings (interpretation)", ""]
    out += [
        "Each cell is the model's severity. 'request seen' means the gateway logged a request "
        "to that endpoint in that run, which supports but does not prove the claim.",
        "",
        "| Finding | " + " | ".join(r["label"] for r in runs) + " |",
        "|---" * (len(runs) + 1) + "|",
    ]
    for row in view["findings"]:
        cells = " | ".join(row["cells"][i] for i in ids)
        out.append(f"| {row['title']} | {cells} |")
    if not view["findings"]:
        out.append("| No rated findings | " + " | ".join("-" for _ in runs) + " |")
    return "\n".join(out) + "\n"


def write(view: dict[str, Any], folder: Path) -> list[Path]:
    folder.mkdir(parents=True, exist_ok=True)
    paths = [folder / "comparison.json", folder / "comparison.md", folder / "comparison.pdf"]
    paths[0].write_text(json.dumps(view, indent=2, default=str), encoding="utf-8")
    paths[1].write_text(markdown(view), encoding="utf-8")
    _pdf(view, paths[2])
    return paths


def _pdf(view: dict[str, Any], path: Path) -> None:
    styles = pdf._styles()
    body = styles["body"]

    def table(rows: list[list[str]]) -> Table:
        cells = [[Paragraph(pdf._esc(cell), body) for cell in row] for row in rows]
        grid = Table(cells, repeatRows=1)
        grid.setStyle(
            TableStyle(
                [("GRID", (0, 0), (-1, -1), 0.3, "#999999"), ("VALIGN", (0, 0), (-1, -1), "TOP")]
            )
        )
        return grid

    runs = view["runs"]
    ids = [run["run_id"] for run in runs]
    head = ["", *(r["label"] for r in runs)]
    story: list[Flowable] = [
        Paragraph("Side-by-side comparison", styles["cover_title"]),
        Spacer(1, 12),
    ]
    if view["partial"]:
        story.append(Paragraph("<b>Partial coverage:</b> at least one run was cut short.", body))
    facts = [head]
    for name, key in (
        ("Ended", "ended"),
        ("Coverage", "coverage"),
        ("Cost (USD)", "cost_usd"),
        ("Key spend (USD)", "key_spend_usd"),
    ):
        facts.append([name, *(_shown(r.get(key)) for r in runs)])
    facts.append(["Requests sent", *(str(r["requests"]["forwarded"]) for r in runs)])
    story += [pdf._section(styles, "Runs (observed)"), Spacer(1, 8), table(facts), Spacer(1, 16)]
    observed = [["Request", *head[1:]]]
    for request, outcome in list(view["observed_paths"].items())[:MAX_PATHS]:
        observed.append([request[:90], *(outcome.get(i, "-") for i in ids)])
    story += [pdf._section(styles, "Requests seen (observed)"), Spacer(1, 8), table(observed)]
    findings = [["Finding", *head[1:]]]
    findings += [[row["title"], *(row["cells"][i] for i in ids)] for row in view["findings"]]
    story += [Spacer(1, 16), pdf._section(styles, "Findings (interpretation)"), Spacer(1, 8)]
    story.append(table(findings) if len(findings) > 1 else Paragraph("No rated findings.", body))
    margins = {"leftMargin": 14 * mm, "rightMargin": 14 * mm}
    SimpleDocTemplate(str(path), pagesize=landscape(A4), **margins).build(story)
