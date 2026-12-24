"""Strix adapter."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from harness.fence import LABEL
from harness.frameworks.base import Framework, Manifest, Outcome
from strix.interface.viewer.transcript import read_run_summary, read_vulnerabilities


if TYPE_CHECKING:
    import subprocess

    from harness.frameworks.base import RunContext


FOUND_VULNERABILITIES = 2
BUDGET_STOP = "reached the scan budget limit"
# Strix's approval judge turns model reasoning off, and some models refuse that
# (GLM-5.3 on OpenRouter answers 400), which then blocks every command. One fixed
# judge also keeps runs with different models gated the same way.
JUDGE_MODEL = "openrouter/deepseek/deepseek-v4.1-flash"


def config_env(run: RunContext) -> dict[str, str]:
    """Settings for Strix's private config file."""
    settings = {
        "STRIX_LLM": run.model,
        "LLM_API_KEY": run.api_key,
        "STRIX_TELEMETRY": "0",
        "STRIX_RUNTIME_BACKEND": "fenced",
    }
    if run.api_base:
        settings["LLM_API_BASE"] = run.api_base
    if run.scope.mode == "non-invasive":
        settings |= {
            "STRIX_ACTION_APPROVALS": "1",
            "STRIX_ACTION_APPROVAL_MODE": "auto",
            "STRIX_ACTION_APPROVAL_MODEL": os.environ.get("HARNESS_JUDGE_MODEL", JUDGE_MODEL),
        }
    return settings


# SARIF messages that record a negative determination, not a claimed weakness.
_NOT_A_LEAD = ("ruled out", "no issue", "not applicable")


def count_leads(run_dir: Path) -> int:
    """Claimed weaknesses in Strix's SARIF: results not marked as a negative finding."""
    total = 0
    for sarif in run_dir.glob("strix_runs/*/findings.sarif"):
        try:
            data = json.loads(sarif.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for run in data.get("runs", []):
            for result in run.get("results", []):
                text = result.get("message", {}).get("text", "").lower()
                if not any(neg in text for neg in _NOT_A_LEAD):
                    total += 1
    return total


def stopped_at_budget(folder: Path) -> bool:
    """Strix ends with status 'completed' even when its budget stopped it."""
    log = folder / "strix.log"
    if not log.is_file():
        return False
    with log.open(encoding="utf-8", errors="replace") as lines:
        return any(BUDGET_STOP in line for line in lines)


class Strix(Framework):
    name = "strix"
    manifest = Manifest(
        name="strix",
        kind="peer",
        license="Apache-2.0",
        external=False,
        commercial_ok=True,
        homepage="https://github.com/usestrix/strix",
    )

    def __init__(self) -> None:
        super().__init__()
        self._process: subprocess.Popen[bytes] | None = None
        self._config: Path | None = None

    def problems(self) -> list[str]:
        return []

    def start(self, run: RunContext) -> None:
        # A private config, so run settings never land in ~/.strix.
        settings = config_env(run)
        self._config = run.run_dir / ".strix-config.json"
        self._config.touch(mode=0o600)
        self._config.write_text(json.dumps({"env": settings}), encoding="utf-8")

        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("STRIX_", "LLM_", "OPENAI_", "OPENROUTER_"))
        }
        env |= {
            "STRIX_DOCKER_SANDBOX_NETWORK": run.fence.network,
            "STRIX_RUN_ID": run.run_id,
            "STRIX_RUN_TYPE": LABEL,
            "HARNESS_SANDBOX_NAME": run.fence.sandbox,
            "HARNESS_PROXY_ENDPOINT": run.fence.proxy_endpoint,
            "PYTHONPATH": str(Path(__file__).resolve().parents[2]),
            "STRIX_SANDBOX_MEM_LIMIT": run.scope.memory,
            "STRIX_SANDBOX_CPUS": str(run.scope.cpus),
            "STRIX_SANDBOX_PIDS_LIMIT": str(run.scope.pids),
        }
        command = [sys.executable, "-m", "harness.strix_entry", "--non-interactive"]
        command += ["--config", str(self._config)]
        for target in run.targets:
            command += ["--target", target.url]
        command += ["--scan-mode", "quick", "--max-budget", str(run.scope.max_budget_usd)]
        command += ["--instruction", run.rules()]
        self._process = self.spawn(run, command, "framework.log", env, run.run_dir)

    def poll(self) -> int | None:
        code = self._process.poll() if self._process else 1
        return 0 if code == FOUND_VULNERABILITIES else code

    def stop(self) -> None:
        super().stop()
        if self._config:
            self._config.unlink(missing_ok=True)

    def collect(self, run: RunContext) -> Outcome:
        leads = count_leads(run.run_dir)
        folders = sorted((run.run_dir / "strix_runs").glob("*/run.json"))
        if not folders:
            return Outcome(note="Strix wrote no run record.", leads=leads)
        folder = folders[-1].parent
        record = read_run_summary(folder)
        results: dict[str, Any] = record.get("scan_results") or {}
        keys = ("executive_summary", "methodology", "technical_analysis", "recommendations")
        cost = (record.get("llm_usage") or {}).get("cost")
        return Outcome(
            cut_short="budget cap reached" if stopped_at_budget(folder) else "",
            summary={key: str(results[key]) for key in keys if results.get(key)},
            findings=[item for item in read_vulnerabilities(folder) if isinstance(item, dict)],
            cost_usd=cost,
            note=f"Strix reported status '{record.get('status', 'unknown')}'.",
            leads=leads,
        )
