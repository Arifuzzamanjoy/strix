"""Local JSON and PDF output. Nothing is sent anywhere."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import Flowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer

from strix.interface.viewer import report_pdf as pdf


if TYPE_CHECKING:
    from pathlib import Path


SECTIONS = (
    ("Executive Summary", "executive_summary"),
    ("Methodology", "methodology"),
    ("Technical Analysis", "technical_analysis"),
    ("Recommendations", "recommendations"),
)


def _money(value: float | None) -> str:
    return "unknown" if value is None else f"${value:.4f}"


def write_reports(run_dir: Path, result: dict[str, Any]) -> Path:
    (run_dir / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    output = run_dir / "report.pdf"
    styles = pdf._styles()
    story: list[Flowable] = [
        Paragraph("Security Assessment", styles["cover_title"]),
        Spacer(1, 16),
        *pdf._markdown_flowables(run_facts(result), styles),
        PageBreak(),
    ]
    for title, key in SECTIONS:
        if text := result["summary"].get(key):
            body = pdf._markdown_flowables(pdf._strip_leading_heading(text), styles)
            story += [pdf._section(styles, title), Spacer(1, 10), *body, Spacer(1, 16)]
    story += [pdf._section(styles, "Findings"), Spacer(1, 12)]
    if not result["findings"]:
        story.append(Paragraph("No rated findings were recorded.", styles["body"]))
    for index, finding in enumerate(result["findings"], start=1):
        story += pdf._finding_flowables(styles, index, finding)
    margins = {"leftMargin": 20 * mm, "rightMargin": 20 * mm}
    SimpleDocTemplate(str(output), pagesize=A4, title="Security Assessment", **margins).build(story)
    return output


def run_facts(result: dict[str, Any]) -> str:
    """What the harness measured, kept apart from what the model wrote."""
    requests = result["requests"]
    cost = result["cost_usd"]
    lines = [
        f"- Engagement: {result['engagement']}",
        f"- Run: {result['run_id']}",
        f"- Targets: {', '.join(result['targets'])}",
        f"- Framework: {result['framework']}",
        f"- Model: {result['model']}",
        f"- Mode: {result['mode']}",
        f"- Started: {result['started']}",
        f"- Minutes: {result['minutes']}",
        f"- Ended because: {result['ended']}",
        f"- Requests sent to the target: {requests['forwarded']}",
        f"- Requests blocked by the gateway: {requests['blocked']}",
        f"- Requests that failed: {requests['failed']}",
        f"- Model cost reported by the framework: {'unknown' if cost is None else f'${cost:.4f}'}",
        # Both are shown because they are measured differently: the gateway counts this run's
        # own calls as the provider priced them, while the key figure is a delta of an
        # account-wide meter that lags a short run and can read $0.0000 for money really spent.
        f"- Model cost measured at the gateway: {_money(result.get('gateway_spend_usd'))}",
        f"- Spend on the OpenRouter key during the run: {_money(result.get('key_spend_usd'))}",
        f"- Framework note: {result['note']}",
        "",
        f"**{result['verdict']}**",
        "",
        "The figures on this page were measured outside the model. The text and findings on the "
        "next pages were written by the model and need a person to confirm them.",
    ]
    return "\n".join(lines)


def verdict(ended: str, forwarded: int) -> str:
    if forwarded == 0:
        return "No request reached the target. Nothing was tested."
    if ended != "finished":
        return "The run was cut short. Coverage is incomplete."
    return "The run finished. An empty list of findings does not prove the target is secure."
