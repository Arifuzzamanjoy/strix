"""DSPy adapter: manifest, findings collection, preflight, and the agent's parser."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from docker import errors

from harness.frameworks import dspy_agent


if TYPE_CHECKING:
    import pytest


def test_manifest_is_permissive_peer_using_the_llm_route() -> None:
    assert dspy_agent.DspyAgent.manifest.name == "dspy"
    assert dspy_agent.DspyAgent.manifest.license == "MIT"
    assert dspy_agent.DspyAgent.manifest.commercial_ok is True
    assert dspy_agent.DspyAgent.needs_llm_route is True  # model calls go through the gateway


def test_collect_reads_findings_and_counts_leads(tmp_path: Path) -> None:
    (tmp_path / dspy_agent.SAVED).write_text(
        json.dumps(
            {
                "findings": [
                    {"title": "exposed document", "severity": "medium"},
                    {"title": "verbose errors", "severity": "low"},
                    "not-a-dict-ignored",
                ],
                "observations": [{"path": "/", "status": 200}],
            }
        ),
        encoding="utf-8",
    )
    outcome = dspy_agent.DspyAgent().collect(SimpleNamespace(run_dir=tmp_path))
    assert outcome.leads == 2  # only the two dict findings count
    assert len(outcome.findings) == 2
    assert "exposed document" in outcome.summary["technical_analysis"]
    assert "1 requests" in outcome.note


def test_collect_handles_missing_output(tmp_path: Path) -> None:
    outcome = dspy_agent.DspyAgent().collect(SimpleNamespace(run_dir=tmp_path))
    assert outcome.leads == 0
    assert outcome.findings == []
    assert "no findings" in outcome.note


def test_problems_reports_a_missing_image(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Images:
        def get(self, _name: str) -> None:
            raise errors.ImageNotFound("nope")

    monkeypatch.setattr(dspy_agent, "connect_docker", lambda: SimpleNamespace(images=_Images()))
    problems = dspy_agent.DspyAgent().problems()
    assert problems and "image missing" in problems[0]


def test_problems_empty_when_image_present(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        dspy_agent,
        "connect_docker",
        lambda: SimpleNamespace(images=SimpleNamespace(get=lambda _n: object())),
    )
    assert dspy_agent.DspyAgent().problems() == []


def _load_runner() -> Any:
    path = Path(__file__).resolve().parents[1] / "containers" / "dspy-agent" / "runner.py"
    spec = importlib.util.spec_from_file_location("dspy_runner", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_runner_parse_findings_json_and_freeform() -> None:
    runner = _load_runner()
    parsed = runner.parse_findings('noise [{"title": "SQLi", "severity": "high"}] trailing')
    assert parsed == [{"title": "SQLi", "severity": "high"}]
    # Free text with no JSON list becomes one finding; empty text yields nothing.
    assert runner.parse_findings("just prose")[0]["title"] == "just prose"
    assert runner.parse_findings("   ") == []


def test_runner_recon_findings_keeps_reachable_paths() -> None:
    runner = _load_runner()
    observations = [
        {"path": "/", "status": 200},
        {"path": "/admin", "status": 404},
        {"path": "/ftp/acquisitions.md", "status": 200},
        {"path": "/down", "error": "ConnectionError"},
    ]
    findings = runner.recon_findings(observations)
    assert [f["title"] for f in findings] == ["reachable: /", "reachable: /ftp/acquisitions.md"]
    assert all(f["severity"] == "info" for f in findings)


def test_runner_observe_counts_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    calls: list[str] = []

    def fake_get(url: str, timeout: float) -> SimpleNamespace:  # noqa: ARG001
        calls.append(url)
        return SimpleNamespace(status_code=200, text="body")

    monkeypatch.setattr(runner.requests, "get", fake_get)
    seen = runner.observe("http://juice.test:3001", ("/", "/robots.txt", "/ftp"), budget=2)
    assert len(seen) == 2  # budget caps the number of requests
    assert calls == ["http://juice.test:3001/", "http://juice.test:3001/robots.txt"]
