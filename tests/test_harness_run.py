"""Time stop, reports and adapter plumbing."""

from __future__ import annotations

import json
import os
import subprocess
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from pypdf import PdfReader

import harness.__main__ as runner
from harness import strix_entry
from harness.frameworks import FRAMEWORKS, Framework
from harness.frameworks.base import Outcome
from harness.frameworks.cairn import Cairn
from harness.report import verdict, write_reports
from harness.scope import load_scope


if TYPE_CHECKING:
    from pathlib import Path


class Stubborn(Framework):
    """Ignores SIGTERM and leaves a child behind."""

    name = "stubborn"

    def problems(self) -> list[str]:
        return []

    def start(self, run: Any) -> None:
        script = "trap '' TERM; sleep 300 & echo $! > child; while :; do sleep 1; done"
        self.process = self.spawn(run, ["bash", "-c", script], "log", {**os.environ}, run.run_dir)

    def poll(self) -> int | None:
        return self.process.poll()

    def collect(self, run: Any) -> Outcome:  # noqa: ARG002
        return Outcome()


def test_stop_kills_the_whole_process_group(tmp_path: Path) -> None:
    framework = Stubborn()
    framework.start(SimpleNamespace(run_dir=tmp_path, seconds=60))
    child = tmp_path / "child"
    while not child.exists() or not child.read_text().strip():
        time.sleep(0.05)
    framework.stop()
    assert framework.poll() is not None
    state = subprocess.run(  # noqa: S603
        ["ps", "-o", "stat=", "-p", child.read_text().strip()],  # noqa: S607
        check=False,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert state == "" or state.startswith("Z")


def test_started_process_carries_its_own_time_limit(tmp_path: Path) -> None:
    run: Any = SimpleNamespace(run_dir=tmp_path, seconds=1)
    process = Stubborn().spawn(run, ["sleep", "60"], "log", {**os.environ}, tmp_path)
    assert process.wait(timeout=10) == 124


def test_cairn_config_stays_inside_the_fence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CAIRN_MOCK", raising=False)
    fence = SimpleNamespace(network="pt-1-in")
    run: Any = SimpleNamespace(fence=fence, model="openrouter/a/b", api_key="real-key")
    config = Cairn()._dispatch_config(run)
    assert config["container"]["network_mode"] == "pt-1-in"
    assert config["workers"][0]["env"]["PI_MODEL"] == "a/b"
    assert "real-key" not in json.dumps(config)


def test_both_frameworks_are_registered() -> None:
    assert {"strix", "cairn"} <= set(FRAMEWORKS)
    assert all(issubclass(item, Framework) for item in FRAMEWORKS.values())


def _scope(tmp_path: Path, budget: float) -> Any:
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps(
            {
                "engagement": "demo",
                "domains": ["example.com"],
                "valid_until": "2026-12-31",
                "window": {"start": "00:00", "end": "23:59", "timezone": "UTC"},
                "max_budget_usd": budget,
            }
        ),
        encoding="utf-8",
    )
    return load_scope(path)


def test_max_budget_override_only_lowers_the_scope_budget(tmp_path: Path) -> None:
    scope = _scope(tmp_path, 0.15)
    assert runner.apply_budget_cap(scope, None) is scope
    assert runner.apply_budget_cap(scope, 0.05).max_budget_usd == 0.05  # tighter wins
    assert runner.apply_budget_cap(scope, 0.9).max_budget_usd == 0.15  # never raises it


def test_cairn_image_flag_points_the_check_at_the_runs_image(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CAIRN_IMAGE", raising=False)
    runner.apply_cairn_image(SimpleNamespace(cairn_image="cairn-worker-lite:pi"))
    assert os.environ["CAIRN_IMAGE"] == "cairn-worker-lite:pi"


def test_cairn_image_flag_absent_leaves_the_env_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAIRN_IMAGE", "already-set")
    runner.apply_cairn_image(SimpleNamespace(cairn_image=None))  # --cairn-image not passed
    runner.apply_cairn_image(SimpleNamespace())  # a command without the flag at all
    assert os.environ["CAIRN_IMAGE"] == "already-set"


def test_verdict_never_calls_an_empty_run_tested() -> None:
    assert "Nothing was tested" in verdict("finished", 0)
    assert "incomplete" in verdict("run hour cap reached", 5)


def test_pdf_is_written_locally(tmp_path: Path) -> None:
    result = {
        "run_id": "abc",
        "engagement": "demo",
        "framework": "strix",
        "model": "openrouter/x",
        "mode": "non-invasive",
        "targets": ["https://example.com"],
        "started": "2026-12-20T10:00:00+00:00",
        "minutes": 3.0,
        "ended": "finished",
        "verdict": verdict("finished", 4),
        "requests": {"forwarded": 4, "blocked": 1, "failed": 0},
        "cost_usd": None,
        "note": "",
        "summary": {"executive_summary": "# Summary\nMissing <b>headers</b> & more"},
        "findings": [{"title": "No CSP header", "severity": "low", "description": "`CSP` unset"}],
    }
    path = write_reports(tmp_path, result)
    text = "".join(page.extract_text() for page in PdfReader(path).pages)
    assert "No CSP header" in text
    assert "Requests sent to the target: 4" in text
    assert json.loads((tmp_path / "result.json").read_text())["run_id"] == "abc"


async def test_strix_reaches_its_proxy_through_the_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(strix_entry.ENDPOINT_ENV, "127.0.0.1:4000")
    session = object.__new__(strix_entry.FencedSession)
    endpoint = await session._resolve_exposed_port(48080)
    assert (endpoint.host, endpoint.port) == ("127.0.0.1", 4000)


def test_env_file_sits_between_the_shell_and_the_saved_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, env = tmp_path / "config.json", tmp_path / ".env"
    config.write_text('{"env": {"STRIX_LLM": "saved", "LLM_API_KEY": "saved"}}', encoding="utf-8")
    env.write_text("STRIX_LLM=file\nLLM_API_KEY=\n", encoding="utf-8")
    monkeypatch.setattr(runner, "CONFIG_PATH", config)
    monkeypatch.setattr(runner, "ENV_PATH", env)
    for name in ("STRIX_LLM", "LLM_API_KEY", "LLM_API_BASE"):
        monkeypatch.delenv(name, raising=False)
    assert runner.model_settings() == ("file", "saved", None)
    monkeypatch.setenv("STRIX_LLM", "shell")
    assert runner.model_settings()[0] == "shell"


def test_gateway_llm_cost_sums_what_the_provider_charged() -> None:
    log = [
        {"kind": "llm", "event": "forwarded", "cost": 0.004},
        {"kind": "llm", "event": "forwarded", "cost": 0.001},
        {"kind": "target", "event": "forwarded"},
        {"kind": "llm", "event": "blocked", "reason": "model budget reached"},
    ]
    assert runner.gateway_llm_cost(log) == pytest.approx(0.005)


def test_gateway_llm_cost_is_zero_without_model_calls() -> None:
    # A routed run that never called the model really did spend nothing.
    assert runner.gateway_llm_cost([{"kind": "target", "event": "forwarded"}]) == 0.0


def test_gateway_llm_cost_is_unknown_for_a_framework_that_calls_the_model_itself() -> None:
    # Strix talks to OpenRouter directly, so the gateway log holds no model call to price.
    # Reporting 0.0 there showed every Strix cell as $0.0000 and dropped it from the grid
    # total, because the benchmark prefers this figure over the key's own meter.
    assert runner.gateway_llm_cost([{"kind": "target", "event": "forwarded"}], routed=False) is None


def test_gateway_llm_cost_is_unknown_when_no_cost_was_reported() -> None:
    # Calls went out but the provider reported no cost, which must not read as "spent nothing".
    log = [{"kind": "llm", "event": "forwarded", "status": 200}]
    assert runner.gateway_llm_cost(log) is None
