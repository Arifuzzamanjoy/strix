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
# Per finding, in the report: how much of the model's account to show, and how many of
# the gateway's own requests to list beside it.
EVIDENCE_CHARS = 600
EVIDENCE_REQUESTS = 6
# A finding's title in a table cell. Cairn turns each fact description into a title and can
# write a very long one, which made reportlab give up on the whole page ("too large on page")
# and take the comparison down with it. The tables show this much; comparison.json keeps the
# title in full, and the heading in the evidence section is clipped the same way.
TITLE_CHARS = 300
# A run of path characters, as written in a title, an account or a command. ':' is not one of
# them, so in "http://host:3000/api" the run starts after the port.
PATH_IN_TEXT = re.compile(r"/[\w./%~-]*")
# An endpoint field written as "GET /login" rather than "/login", and the scheme and host of
# one written as a whole address.
METHOD_PREFIX = re.compile(r"^[A-Za-z]+\s+(?=/|[A-Za-z][\w+.-]*://)")
URL_PREFIX = re.compile(r"^[A-Za-z][\w+.-]*://[^/\s]*")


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


def _rating(item: evidence.Evidence) -> str:
    """The model's severity, or that it gave none. Never a severity this code made up."""
    return item.severity if item.severity else "not rated"


def _clip(text: str, limit: int) -> str:
    """One line, short enough for a table cell, with nothing cut mid-escape."""
    flat = " ".join(str(text).split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def bare_path(path: str) -> str:
    """A path without its query string, its fragment or trailing punctuation."""
    return re.split(r"[?#]", path, maxsplit=1)[0].rstrip("/.") or "/"


def _after_host(found: str) -> str:
    """The path part of a run that began at the "//" of a web address.

    A run of path characters stops at ":", so a port split "http://host:3000/api" into "//host"
    and "/api" by itself, while "https://example.com/api" stayed whole and named no "/api" at
    all. Evidence then went missing for every finding written with an ordinary address, which
    is what a run against a real domain writes.
    """
    if not found.startswith("//"):
        return found
    _host, slash, path = found[2:].partition("/")
    return slash + path if slash else "/"


def paths_named(text: str) -> set[str]:
    """Every path this text names, each taken whole.

    Taking each one whole is what keeps a path from being read inside another: ``/rest/api``
    names only ``/rest/api``, while ``https://example.com/api`` names ``/api`` and not the
    host it sits on.
    """
    return {bare_path(_after_host(found)) for found in PATH_IN_TEXT.findall(text)}


def endpoint_path(endpoint: str) -> str:
    """The path an endpoint field names, however the framework wrote it.

    This field is compared against the gateway's own log, so the two have to be read the same
    way. Taken literally, "/login" matched a logged GET /login but "https://example.com/login",
    "/login/", "GET /login" and "/login?x=1" all failed to, and the finding was reported with
    no matching request though the request was right there in the log.
    """
    written = METHOD_PREFIX.sub("", endpoint.strip())
    # The host is taken off first: a port stops a run of path characters, so searching
    # "http://host:3000/login" for a path found "//host" and read the endpoint as the site root.
    text = URL_PREFIX.sub("", written)
    if text != written and not text.startswith("/"):
        return "/"
    found = PATH_IN_TEXT.search(text)
    return bare_path(_after_host(found.group())) if found else ""


def mentions_path(account: str, path: str) -> bool:
    """Whether this text names this exact path, rather than a longer or a shorter one.

    A plain substring test put a logged ``GET /api`` under a finding that only ever mentioned
    ``/api/Products0`` -- evidence for a different request -- and, with nothing checked to the
    left of the match, under a finding about ``/rest/api`` too. Both are excluded now, while a
    full URL still names its path. A file extension stays part of the path, so
    ``/package.json`` is not ``/package``.
    """
    bare = bare_path(path)
    if bare == "/":
        # Any text naming any path holds a "/"; a finding about the homepage is matched on its
        # endpoint instead, which is exact.
        return False
    return bare in paths_named(account)


def supporting(run: dict[str, Any], item: evidence.Evidence) -> list[str]:
    """Gateway requests that support this finding, as measured.

    A request counts when the finding names its endpoint, or when the model's own account of
    the finding names that path. Both are observed facts about the request log, kept apart
    from the model's claim.
    """
    hits = []
    # The title counts as part of the finding's own words: a framework that writes no account at
    # all (Cairn gives a title and an id) still names the path there, and the request it names
    # was logged. Leaving the title out reported "no matching request" against a request the
    # gateway had plainly seen.
    account = f"{item.title} {item.raw_output} {item.command}"
    for request, outcome in requested(run).items():
        path = request.split(" ", 1)[1] if " " in request else request
        if not path:
            continue
        endpoint = endpoint_path(item.endpoint)
        if (endpoint and endpoint == bare_path(path)) or (
            len(path) > 1 and mentions_path(account, path)
        ):
            hits.append(f"{request} -> {outcome}")
    return hits[:EVIDENCE_REQUESTS]


def group_findings(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Put findings that describe the same issue in one row."""
    groups: list[dict[str, Any]] = []
    for run in runs:
        for item in run["evidence"]:
            # Narrative sections are prose about the run, not findings. Everything else that the
            # framework reported belongs in the table, rated or not: filtering on severity here
            # silently dropped every DSPy and Cairn finding, so those columns always read
            # "not reported" however much the run had actually found.
            if item.kind != "interpretation" or item.refs.get("narrative"):
                continue
            cwe = str(item.refs.get("cwe", ""))
            for group in groups:
                here = endpoint_path(item.endpoint)
                same_place = bool(here) and here == endpoint_path(group["endpoint"])
                if (
                    (same_place and cwe and cwe == group["cwe"])
                    or _same_issue(group, item)
                    or _similar(group, item)
                ):
                    break
            else:
                group = {
                    "title": item.title,
                    "endpoint": item.endpoint,
                    "cwe": cwe,
                    "issue_class": issue_class(item.title),
                    "paths": issue_paths(item),
                    "by": {},
                }
                groups.append(group)
            _narrow_paths(group, issue_paths(item))
            # Every finding a run reported, not just its first of this issue. Keeping one per
            # run dropped the rest: a run that reported two different SQL injections on one
            # path had the second disappear from the table, the evidence and the JSON alike.
            group["by"].setdefault(run["run_id"], []).append(item)
    return groups


def _narrow_paths(group: dict[str, Any], paths: set[str]) -> None:
    """Keep the paths the group's findings agree on.

    Narrowing, rather than widening, is what holds /rest/products and /rest/users apart even
    when a third finding names both: widening let that finding bridge them into one row, in
    every order the runs could come in. A finding that names no path does not narrow anything.
    """
    if paths:
        group["paths"] = (group["paths"] & paths) or group["paths"] or paths


def _elsewhere(group: dict[str, Any], item: evidence.Evidence) -> bool:
    """Whether both name paths and share none, which makes them different pages."""
    paths, known = issue_paths(item), group["paths"]
    return bool(paths and known) and not (paths & known)


def _similar(group: dict[str, Any], item: evidence.Evidence) -> bool:
    klass = issue_class(item.title)
    if klass and group.get("issue_class") and klass != group["issue_class"]:
        # Two titles that name different classes are different issues, however alike their
        # wording: "NoSQL injection in the search filter" and "SQL injection in the q
        # parameter" share most of their words and must still be reported apart.
        return False
    if _elsewhere(group, item):
        # "SQL injection in /rest/products" and "SQL injection in /rest/users" differ by one
        # word out of five, so wording alone put two pages on one row.
        return False
    left, right = _words(group["title"]), _words(item.title)
    return bool(left and right) and len(left & right) / len(left | right) >= 0.6


# Vulnerability classes, as the words a framework actually writes in a title. Two findings join
# one row only when they name the SAME class on the SAME path, so SQL injection and XSS on one
# path stay apart, and one class on two paths stays apart. A wrong merge in a client's report is
# worse than a missed one, so anything this cannot classify is left on its own row.
ISSUE_CLASSES: tuple[tuple[str, tuple[str, ...]], ...] = (
    # A class of its own, and listed first: a NoSQL injection is not a SQL injection, and
    # merging the two would put a client's two findings on one row under the wrong name.
    ("nosql injection", ("nosql injection", "nosqli", "no-sql injection", "nosql-injection")),
    ("sql injection", ("sql injection", "sqli", "sql-injection")),
    ("cross-site scripting", ("cross-site scripting", "cross site scripting", "xss")),
    ("path traversal", ("path traversal", "directory traversal", "lfi")),
    ("directory listing", ("directory listing", "directory index")),
    ("broken access control", ("idor", "bola", "broken object level", "access control")),
    ("ssrf", ("ssrf", "server-side request forgery")),
    ("csrf", ("csrf", "cross-site request forgery")),
    ("command injection", ("command injection", "rce", "remote code execution")),
    ("xxe", ("xxe", "xml external entity")),
    ("open redirect", ("open redirect",)),
    ("information disclosure", ("information disclosure", "sensitive data exposure")),
)


def _keywords(words: tuple[str, ...]) -> re.Pattern[str]:
    """Those words where a title writes them as words, not inside a longer one.

    A plain ``word in title`` read "rce" inside "source" and "force", so "Exposed source map"
    and "No brute force protection" were both classed as command injection and merged into one
    finding. Nothing may precede a keyword that would make it part of another word or
    hyphenated name ("nosql injection" is not "sql injection"); a letter after it rules it out
    as well, while a hyphen after it does not ("SQLi-based" is still SQL injection).
    """
    return re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(w) for w in words) + r")(?!\w)")


CLASS_KEYWORDS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, _keywords(words)) for name, words in ISSUE_CLASSES
)


def issue_class(text: str) -> str:
    """The vulnerability class a title names, or "" when it names none this knows."""
    low = text.lower()
    for name, keywords in CLASS_KEYWORDS:
        if keywords.search(low):
            return name
    return ""


def issue_paths(item: evidence.Evidence) -> set[str]:
    """Paths this finding is about: its endpoint, and any path written in its title."""
    found = {endpoint_path(item.endpoint)} if item.endpoint else set()
    found |= paths_named(item.title)
    return {path for path in found if len(path) > 1}


def _same_issue(group: dict[str, Any], item: evidence.Evidence) -> bool:
    """Whether this finding is the same issue as the group: same class, same path."""
    klass = issue_class(item.title)
    if not klass or klass != group.get("issue_class"):
        return False
    paths = issue_paths(item) & group.get("paths", set())
    return bool(paths)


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
        cells, detail = {}, {}
        for run in runs:
            items = group["by"].get(run["run_id"]) or []
            if not items:
                # Only ever means this run did not report it.
                cells[run["run_id"]] = "not reported"
                continue
            ratings, records = [], []
            for item in items:
                support = supporting(run, item)
                seen = "request seen" if support else "no matching request"
                ratings.append(f"{_rating(item)} ({seen})")
                records.append(
                    {
                        "title": item.title,
                        "framework": item.framework or item.source,
                        "severity": _rating(item),
                        "account": _clip(item.raw_output, EVIDENCE_CHARS),
                        "command": _clip(item.command, EVIDENCE_CHARS),
                        "requests": support,
                    }
                )
            # A run that reported this issue twice is rated twice, so the table says as much as
            # the evidence section below it.
            cells[run["run_id"]] = "; ".join(ratings)
            detail[run["run_id"]] = records
        rows.append(
            {
                "title": group["title"],
                "endpoint": group["endpoint"],
                "cells": cells,
                "evidence": detail,
            }
        )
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
        "Each cell is the severity the model gave, or 'not rated' where it gave none, and how "
        "many of the gateway's own requests support it. 'not reported' means only that the run "
        "did not report that finding. A request seen supports a claim; it does not prove it.",
        "",
        "| Finding | " + " | ".join(r["label"] for r in runs) + " |",
        "|---" * (len(runs) + 1) + "|",
    ]
    for row in view["findings"]:
        cells = " | ".join(row["cells"][i] for i in ids)
        out.append(f"| {_cell(_clip(row['title'], TITLE_CHARS))} | {cells} |")
    if not view["findings"]:
        out.append("| No findings reported | " + " | ".join("-" for _ in runs) + " |")
    out += _evidence_markdown(view)
    return "\n".join(out) + "\n"


def _cell(text: str) -> str:
    """Text safe inside a markdown table cell.

    Evidence comes from the target and from the model, so it can hold a pipe or a newline,
    either of which would break the row apart and shift every later column.
    """
    return " ".join(str(text).split()).replace("\\", "\\\\").replace("|", "\\|")


def _evidence_markdown(view: dict[str, Any]) -> list[str]:
    """Per finding: what each framework claimed, and the requests that were actually seen."""
    labels = {run["run_id"]: run["label"] for run in view["runs"]}
    rows = [row for row in view["findings"] if row.get("evidence")]
    if not rows:
        return []
    out = [
        "",
        "## Evidence behind each finding",
        "",
        "The account is the model's own words (interpretation). The requests under it are the "
        "gateway's log of what was actually sent (observed).",
    ]
    for row in rows:
        out += ["", f"### {_cell(_clip(row['title'], TITLE_CHARS))}", ""]
        for run_id, details in row["evidence"].items():
            for detail in details:
                out += _finding_markdown(labels.get(run_id, run_id), row["title"], detail)
    return out


def _as_reported(row_title: str, detail: dict[str, Any]) -> str:
    """How this run worded the finding, where that is not the row's own title.

    A row is named after the first finding of the issue, so a run that worded it differently,
    or reported a second one of the same issue, is named here under its own title. Without it
    a second finding would be rated in the table with nothing to say which finding it was.
    """
    if detail["title"] == row_title:
        return ""
    return f" - reported as: {_cell(_clip(detail['title'], TITLE_CHARS))}"


def _finding_markdown(label: str, row_title: str, detail: dict[str, Any]) -> list[str]:
    """One run's account of one finding, and the requests seen behind it."""
    out = [f"**{label}** - severity {detail['severity']}{_as_reported(row_title, detail)}"]
    if detail["command"]:
        out += ["", "Proof of concept, as the model gave it:", "", "```", detail["command"], "```"]
    if detail["account"]:
        out += ["", f"Account (model): {_cell(detail['account'])}"]
    if detail["requests"]:
        out += ["", "Requests seen (observed):", ""]
        out += [f"- `{_cell(request)}`" for request in detail["requests"]]
    else:
        out += ["", "Requests seen (observed): none matching."]
    out.append("")
    return out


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
    findings += [
        [_clip(row["title"], TITLE_CHARS), *(row["cells"][i] for i in ids)]
        for row in view["findings"]
    ]
    story += [Spacer(1, 16), pdf._section(styles, "Findings (interpretation)"), Spacer(1, 8)]
    story.append(table(findings) if len(findings) > 1 else Paragraph("No findings reported.", body))
    labels = {run["run_id"]: run["label"] for run in runs}
    detailed = [row for row in view["findings"] if row.get("evidence")]
    if detailed:
        story += [
            Spacer(1, 16),
            pdf._section(styles, "Evidence behind each finding"),
            Spacer(1, 8),
            Paragraph(
                "The account is the model's own words (interpretation). The requests are the "
                "gateway's log of what was sent (observed).",
                body,
            ),
        ]
        for row in detailed:
            # pdf._esc is what keeps target and model text from being read as the PDF
            # library's own markup, which a stray '<' or '&' in evidence would otherwise be.
            title = _clip(row["title"], TITLE_CHARS)
            story += [Spacer(1, 10), Paragraph(f"<b>{pdf._esc(title)}</b>", body)]
            for run_id, details in row["evidence"].items():
                for detail in details:
                    label = labels.get(run_id, run_id)
                    reported = _as_reported(row["title"], detail).replace(" - reported as: ", "")
                    lines = [f"{label} - severity {detail['severity']}"]
                    if reported:
                        lines.append(f"Reported as: {reported}")
                    if detail["command"]:
                        lines.append(f"Proof of concept (model): {detail['command']}")
                    if detail["account"]:
                        lines.append(f"Account (model): {detail['account']}")
                    lines.append(
                        "Requests seen (observed): "
                        + ("; ".join(detail["requests"]) or "none matching.")
                    )
                    # table() escapes each cell itself; escaping here too shows the markup.
                    story.append(table([[line] for line in lines]))
    margins = {"leftMargin": 14 * mm, "rightMargin": 14 * mm}
    SimpleDocTemplate(str(path), pagesize=landscape(A4), **margins).build(story)
