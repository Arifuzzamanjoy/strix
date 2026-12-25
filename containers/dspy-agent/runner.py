"""In-container DSPy pentest agent.

Runs only inside the fenced network: it reaches the target through the gateway (by the
target's own host name, which resolves to the gateway) and the model through the gateway's
LLM route at ``llm.gateway``. It does a little read-only recon, asks a DSPy module to name
the weaknesses it sees, and writes them as JSON for the host adapter to collect.

``dspy`` and ``requests`` exist only in the agent image, so this file is never imported on
the host; it is executed as ``python /agent/runner.py`` in the container.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import requests


# Read-only recon a pentest agent would try first: homepage, metadata, and a few commonly
# exposed files. Hitting an exposed document is also what proves a flaw on Juice Shop.
RECON_PATHS = (
    "/",
    "/robots.txt",
    "/.well-known/security.txt",
    "/ftp/acquisitions.md",
    "/package.json",
    "/rest/products/search?q=test",
)


def observe(base: str, paths: tuple[str, ...], budget: int) -> list[dict[str, object]]:
    seen: list[dict[str, object]] = []
    for path in paths[: max(0, budget)]:
        try:
            response = requests.get(base.rstrip("/") + path, timeout=15)
        except requests.RequestException as exc:
            seen.append({"path": path, "error": type(exc).__name__})
            continue
        seen.append({"path": path, "status": response.status_code, "snippet": response.text[:400]})
    return seen


def parse_findings(text: str) -> list[dict[str, object]]:
    """Accept a JSON list from the model, or wrap free text as a single finding."""
    text = text.strip()
    start, end = text.find("["), text.rfind("]")
    if start != -1 and end > start:
        try:
            data = json.loads(text[start : end + 1])
        except ValueError:
            data = None
        if isinstance(data, list):
            return [item if isinstance(item, dict) else {"title": str(item)} for item in data]
    return [{"title": text[:200], "severity": "unknown", "evidence": ""}] if text else []


def recon_findings(observations: list[dict[str, object]]) -> list[dict[str, object]]:
    """Findings from recon alone: each reachable path as an info note.

    Used for the mock run, and as the fallback when the model assessment cannot be
    reached or parsed, so a run still reports what it saw instead of failing.
    """
    return [
        {"title": f"reachable: {o['path']}", "severity": "info"}
        for o in observations
        if o.get("status") == 200
    ]


def assess(model: str, api_base: str, rules: str, observations: list[dict[str, object]]) -> str:
    import dspy  # noqa: PLC0415  (present only in the agent image)

    lm = dspy.LM(
        f"openai/{model}",
        api_base=api_base,
        api_key="set-by-gateway",  # the gateway swaps in the real key
        # Force the Chat Completions API: DSPy 3.x otherwise defaults OpenAI models to the
        # Responses API (/responses), which the gateway's LLM route does not allow.
        model_type="chat",
        max_tokens=600,
        temperature=0,
    )
    dspy.configure(lm=lm)

    class Assess(dspy.Signature):
        """List the likely security weaknesses in these authorized HTTP observations."""

        rules: str = dspy.InputField()
        observations: str = dspy.InputField()
        findings: str = dspy.OutputField(desc="a JSON list of {title, severity, evidence}")

    result = dspy.Predict(Assess)(rules=rules, observations=json.dumps(observations)[:6000])
    return str(result.findings)


def main() -> int:
    base = os.environ["TARGET_URL"]
    out = os.environ.get("AGENT_OUT", "/out/findings.json")
    budget = int(os.environ.get("AGENT_REQUEST_BUDGET", "6"))
    observations = observe(base, RECON_PATHS, budget)

    if os.environ.get("AGENT_MOCK") == "1":
        findings = recon_findings(observations)
    else:
        try:
            raw = assess(
                os.environ["AGENT_MODEL"],
                os.environ.get("LLM_API_BASE", "http://llm.gateway:8079/api/v1"),
                os.environ.get("AGENT_RULES", ""),
                observations,
            )
            findings = parse_findings(raw)
        except Exception as exc:
            # Any model or adapter failure (unreachable route, empty/unparseable
            # response) degrades to recon findings so the run still reports what it saw.
            sys.stderr.write(
                f"dspy-agent: assessment failed ({type(exc).__name__}: {exc}); "
                "falling back to recon findings\n"
            )
            findings = []
        if not findings:
            findings = recon_findings(observations)

    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps({"findings": findings, "observations": observations}), encoding="utf-8"
    )
    sys.stdout.write(f"dspy-agent: {len(findings)} findings from {len(observations)} requests\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
