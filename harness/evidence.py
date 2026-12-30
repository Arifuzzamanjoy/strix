"""One record format for every fact and finding, whatever produced it.

``observed`` records were measured by the runner or a lookup service.
``interpretation`` records are a model's conclusions and need a person to confirm them.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal


if TYPE_CHECKING:
    from pathlib import Path


Kind = Literal["observed", "interpretation"]
RAW_LIMIT = 4000


@dataclass(frozen=True)
class Evidence:
    source: str  # gateway, passive:<lookup>, or the framework name
    kind: Kind
    title: str
    command: str
    raw_output: str
    timestamp: str
    framework: str = ""
    model: str = ""
    run_id: str = ""
    target: str = ""
    endpoint: str = ""
    method: str = ""
    severity: str = ""
    refs: dict[str, Any] = field(default_factory=dict)
    id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "raw_output", self.raw_output[:RAW_LIMIT])
        if not self.id:
            parts = (self.source, self.run_id, self.title, self.command, self.timestamp)
            key = "|".join((*parts, self.endpoint))
            object.__setattr__(self, "id", hashlib.sha256(key.encode()).hexdigest()[:12])


def iso(value: float | str | None) -> str:
    """A UTC ISO timestamp from epoch seconds or Strix's '%Y-%m-%d %H:%M:%S UTC'."""
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, UTC).isoformat(timespec="seconds")
    if isinstance(value, str) and value:
        try:
            parsed = datetime.strptime(value, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
        except ValueError:
            return value
        return parsed.isoformat(timespec="seconds")
    return ""


def from_gateway(entries: list[dict[str, Any]], run: dict[str, Any]) -> list[Evidence]:
    """Each request the gateway forwarded, blocked or failed to forward."""
    records = []
    for entry in entries:
        if entry.get("kind") != "target":
            continue
        outcome = entry["event"]
        if outcome == "forwarded":
            detail = f"status {entry['status']}, {entry['bytes']} bytes"
        else:
            detail = entry.get("reason", "")
        target = f"{entry['host']}:{entry['port']}"
        records.append(
            Evidence(
                source="gateway",
                kind="observed",
                title=f"{outcome}: {entry['method']} {entry['path']}",
                command=f"{entry['method']} {entry['path']} (Host: {target})",
                raw_output=detail,
                timestamp=iso(entry.get("time")),
                framework=run["framework"],
                model=run["model"],
                run_id=run["run_id"],
                target=target,
                endpoint=str(entry["path"]).split("?", 1)[0],
                method=entry["method"],
                refs={"event": outcome, "status": entry.get("status")},
            )
        )
    return records


def from_strix(findings: list[dict[str, Any]], run: dict[str, Any]) -> list[Evidence]:
    """Strix's vulnerabilities.json. Its SARIF file carries the same findings."""
    records = []
    for finding in findings:
        command = finding.get("poc_script_code") or finding.get("poc_description") or ""
        raw = finding.get("evidence") or finding.get("technical_analysis") or ""
        refs = {
            key: finding[key]
            for key in ("id", "cwe", "cvss", "confidence", "http_exchange_ids", "description")
            if finding.get(key) not in (None, "", [])
        }
        records.append(
            Evidence(
                source="strix",
                kind="interpretation",
                title=str(finding.get("title") or "Untitled finding"),
                command=str(command),
                raw_output=str(raw),
                timestamp=iso(finding.get("timestamp")),
                framework=run["framework"],
                model=run["model"],
                run_id=run["run_id"],
                target=str(finding.get("target") or ""),
                endpoint=str(finding.get("endpoint") or ""),
                method=str(finding.get("method") or ""),
                severity=str(finding.get("severity") or "").lower(),
                refs=refs,
            )
        )
    return records


def from_summary(summary: dict[str, str], run: dict[str, Any], stamp: str) -> list[Evidence]:
    """The framework's narrative sections, kept as interpretation.

    These are prose about the run as a whole, not findings, so they carry ``narrative`` in
    ``refs``. The comparison used to keep them out of its findings table by dropping every
    record with no severity, which dropped the frameworks' real findings along with them.
    """
    return [
        Evidence(
            source=run["framework"],
            kind="interpretation",
            title=f"{key.replace('_', ' ')}",
            command="",
            raw_output=text,
            timestamp=stamp,
            framework=run["framework"],
            model=run["model"],
            run_id=run["run_id"],
            refs={"narrative": key},
        )
        for key, text in summary.items()
    ]


def write(path: Path, records: list[Evidence]) -> None:
    with path.open("w", encoding="utf-8") as output:
        output.writelines(json.dumps(asdict(record)) + "\n" for record in records)


def read(path: Path) -> list[Evidence]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [Evidence(**json.loads(line)) for line in lines if line.strip()]


def for_run(run_dir: Path) -> list[Evidence]:
    """Rebuild the records of a finished run from what it wrote."""
    result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    log_path = run_dir / "requests.jsonl"
    entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    records = from_gateway(entries, result)
    if result["framework"] == "strix":
        records += from_strix(result["findings"], result)
    else:
        records += from_items(result["findings"], result)
    return records + from_summary(result["summary"], result, result["started"])


def from_items(findings: list[dict[str, Any]], run: dict[str, Any]) -> list[Evidence]:
    """Findings from any framework that is not Strix, keeping what the item already says.

    The severity and the account of what was done were previously thrown away: the whole item
    was dumped into ``raw_output`` and the record was built with no severity at all. The
    comparison then dropped every one of these findings, so only Strix ever appeared in the
    side-by-side table while the other frameworks read "not reported".
    """
    records = []
    for item in findings:
        shown = ("title", "severity", "evidence", "technical_analysis", "description", "poc")
        records.append(
            Evidence(
                source=run["framework"],
                kind="interpretation",
                title=str(item.get("title") or "Untitled finding"),
                command=str(item.get("poc") or ""),
                # No json.dumps fallback: a framework that gives no account of a finding (Cairn
                # carries only a title and an id) had its whole item printed as the "account" in
                # the report, so a client read raw JSON instead of a sentence. The title already
                # carries Cairn's description, and every other key is kept in refs and the JSON.
                raw_output=str(
                    item.get("evidence")
                    or item.get("technical_analysis")
                    or item.get("description")
                    or ""
                ),
                timestamp=iso(item.get("timestamp")) or str(run.get("started", "")),
                framework=run["framework"],
                model=run["model"],
                run_id=run["run_id"],
                endpoint=str(item.get("endpoint") or ""),
                severity=str(item.get("severity") or ""),
                refs={k: v for k, v in item.items() if k not in shown and v not in (None, "", [])},
            )
        )
    return records
