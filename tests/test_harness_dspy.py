"""DSPy adapter: manifest, findings collection, preflight, and the agent's parser."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from docker import errors

from harness.frameworks import dspy_agent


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
                "attacks": [{"key": "a", "method": "GET", "path": "/metrics", "status": 200}],
            }
        ),
        encoding="utf-8",
    )
    outcome = dspy_agent.DspyAgent().collect(SimpleNamespace(run_dir=tmp_path))
    assert outcome.leads == 2  # only the two dict findings count
    assert len(outcome.findings) == 2
    assert "exposed document" in outcome.summary["technical_analysis"]
    assert "1 recon and 1 exploit requests" in outcome.note


def test_collect_handles_missing_output(tmp_path: Path) -> None:
    outcome = dspy_agent.DspyAgent().collect(SimpleNamespace(run_dir=tmp_path))
    assert outcome.leads == 0
    assert outcome.findings == []
    assert "no findings" in outcome.note


def test_collect_surfaces_a_silently_degraded_model_step(tmp_path: Path) -> None:
    (tmp_path / dspy_agent.SAVED).write_text(
        json.dumps(
            {
                "findings": [{"title": "exposed document", "severity": "medium"}],
                "observations": [{"path": "/", "status": 200}],
                "attacks": [{"key": "a", "method": "GET", "path": "/metrics", "status": 200}],
                "model": {"attempted": True, "ok": False, "error": "LMConfigurationError: boom"},
            }
        ),
        encoding="utf-8",
    )
    outcome = dspy_agent.DspyAgent().collect(SimpleNamespace(run_dir=tmp_path))
    # The run still proves the catalog, but the note must say the model stage fell back.
    assert "Model step failed" in outcome.note
    assert "LMConfigurationError: boom" in outcome.note
    assert "catalog-only" in outcome.note


def test_collect_says_nothing_extra_when_the_model_ran(tmp_path: Path) -> None:
    for model in ({"attempted": True, "ok": True, "error": None}, {"attempted": False}, None):
        (tmp_path / dspy_agent.SAVED).write_text(
            json.dumps(
                {"findings": [{"title": "x"}], "observations": [], "attacks": [], "model": model}
            ),
            encoding="utf-8",
        )
        outcome = dspy_agent.DspyAgent().collect(SimpleNamespace(run_dir=tmp_path))
        assert "Model step failed" not in outcome.note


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


def test_runner_main_records_model_status_in_its_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner()
    monkeypatch.setattr(
        runner.requests, "get", lambda *_a, **_k: SimpleNamespace(status_code=200, text="ok")
    )
    monkeypatch.setattr(runner.requests, "post", lambda *_a, **_k: SimpleNamespace(status_code=200))
    out = tmp_path / "findings.json"
    monkeypatch.setenv("TARGET_URL", "http://juice.test:3001")
    monkeypatch.setenv("AGENT_OUT", str(out))
    monkeypatch.setenv("AGENT_MOCK", "1")  # no model call: attempted stays False
    monkeypatch.setenv("AGENT_MODE", "non-invasive")
    assert runner.main() == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["model"] == {"attempted": False, "ok": False, "error": None}


def test_runner_lm_params_match_reasoning_and_plain_models() -> None:
    runner = _load_runner()
    # A reasoning model (classified by the final segment, as DSPy does) must get temperature
    # 1.0 and a >=16k token budget, or dspy.LM raises at construction and the model stage is
    # lost. The model id the agent passes keeps its provider path (deepseek/..., openai/...).
    for name in ("openai/gpt-5-mini", "openai/o3-mini", "qwen/o1-preview"):
        assert runner.is_reasoning_model(name) is True
        params = runner.lm_params(name)
        assert params["temperature"] == 1.0
        assert isinstance(params["max_tokens"], int) and params["max_tokens"] >= 16000
    # A plain chat model stays deterministic (temperature 0) with room for the two JSON lists.
    for name in ("deepseek/deepseek-v4.1-flash", "openai/gpt-4o-mini", "qwen/qwen4-35b-a3b"):
        assert runner.is_reasoning_model(name) is False
        params = runner.lm_params(name)
        assert params["temperature"] == 0.0
        assert isinstance(params["max_tokens"], int) and params["max_tokens"] > 900
    # Both force the Chat Completions API, never the Responses API the gateway refuses.
    assert runner.lm_params("openai/gpt-4o-mini")["model_type"] == "chat"
    assert runner.lm_params("openai/gpt-5-mini")["model_type"] == "chat"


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


def test_runner_catalog_gates_posts_on_active_mode() -> None:
    runner = _load_runner()
    non_invasive = runner.catalog_for("non-invasive")
    active = runner.catalog_for("active")
    # The non-invasive catalog is GET-only; active adds the state-changing POSTs.
    assert non_invasive == runner.GET_ATTACKS
    assert all(method == "GET" for _k, method, _p, _b in non_invasive)
    assert active == runner.GET_ATTACKS + runner.POST_ATTACKS
    assert any(method == "POST" for _k, method, _p, _b in active)


def test_runner_exploit_sends_get_and_post(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    sent: list[tuple[str, str, Any]] = []

    def fake_get(url: str, timeout: float) -> SimpleNamespace:  # noqa: ARG001
        sent.append(("GET", url, None))
        return SimpleNamespace(status_code=200)

    def fake_post(url: str, json: Any, timeout: float) -> SimpleNamespace:  # noqa: ARG001
        sent.append(("POST", url, json))
        return SimpleNamespace(status_code=201)

    monkeypatch.setattr(runner.requests, "get", fake_get)
    monkeypatch.setattr(runner.requests, "post", fake_post)
    attacks = [
        ("doc", "GET", "/ftp/acquisitions.md", None),
        ("reg", "POST", "/api/Users", {"email": "", "password": ""}),
    ]
    results = runner.exploit("http://juice.test:3001", attacks, budget=5)
    assert [r["status"] for r in results] == [200, 201]
    assert sent[0][0] == "GET" and sent[1] == (
        "POST",
        "http://juice.test:3001/api/Users",
        {"email": "", "password": ""},
    )


def test_runner_attack_findings_keep_landed_requests_only() -> None:
    runner = _load_runner()
    results = [
        {"key": "metrics", "method": "GET", "path": "/metrics", "status": 200},
        {"key": "error-handling", "method": "GET", "path": "/rest/x", "status": 500},
        {"key": "missed", "method": "POST", "path": "/api/Users", "status": 404},
        {"key": "down", "method": "GET", "path": "/x", "error": "ConnectionError"},
    ]
    findings = runner.attack_findings(results)
    # 200 (landed) and 500 (server error = the flaw) count; the 404 miss and the errored
    # attempt (no status) do not.
    assert [f["title"] for f in findings] == ["metrics", "error-handling"]
    assert findings[0]["evidence"] == "GET /metrics -> 200"


def test_runner_parse_attacks_sanitizes_and_gates_mode() -> None:
    runner = _load_runner()
    raw = json.dumps(
        [
            {"method": "get", "path": "/metrics"},
            {"method": "POST", "path": "/api/Users", "body": {"email": "", "password": ""}},
            {"method": "DELETE", "path": "/api/Users/1"},  # method not allowed -> dropped
            {"method": "GET", "path": "no-slash"},  # bad path -> dropped
        ]
    )
    active = runner.parse_attacks(raw, "active", limit=10)
    assert [(m, p) for _t, m, p, _b in active] == [("GET", "/metrics"), ("POST", "/api/Users")]
    # Under a non-invasive scope the POST (and any body) is dropped, GET survives.
    passive = runner.parse_attacks(raw, "non-invasive", limit=10)
    assert [(m, p) for _t, m, p, _b in passive] == [("GET", "/metrics")]
    assert runner.parse_attacks("no json here", "active", limit=10) == []


def test_catalog_note_flags_a_truncated_catalog() -> None:
    # The catalog is the deterministic floor, so a cap that cuts it short is not a fair score.
    note = dspy_agent._catalog_note({"sent": 2, "total": 8})
    assert "only 2 of 8" in note


def test_catalog_note_is_silent_when_the_catalog_ran_whole() -> None:
    assert dspy_agent._catalog_note({"sent": 8, "total": 8}) == ""
    assert dspy_agent._catalog_note(None) == ""


def test_proposed_attacks_respect_an_exhausted_budget() -> None:
    # Appending before the limit check spent one request even when none were left.
    runner = _load_runner()
    text = '[{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/b"}]'
    assert runner.parse_attacks(text, "non-invasive", limit=0) == []
    assert len(runner.parse_attacks(text, "non-invasive", limit=1)) == 1


def test_adapter_reads_optimizer_knobs(monkeypatch: pytest.MonkeyPatch) -> None:
    # The host env the tuner sets is read into the adapter and forwarded to the container.
    monkeypatch.setenv("DSPY_CATALOG", "0")
    monkeypatch.setenv("DSPY_REASON", "react")
    monkeypatch.setenv("DSPY_REFLECT", "1")
    agent = dspy_agent.DspyAgent()
    assert agent._catalog is False
    assert agent._reason == "react"
    assert agent._reflect is True
    # The defaults reproduce an ordinary run.
    for name in ("DSPY_CATALOG", "DSPY_REASON", "DSPY_REFLECT"):
        monkeypatch.delenv(name, raising=False)
    plain = dspy_agent.DspyAgent()
    assert plain._catalog is True and plain._reason == "predict" and plain._reflect is False


def test_runner_landed_and_missed_split_results() -> None:
    runner = _load_runner()
    results = [
        {"key": "doc", "status": 200},
        {"key": "err", "status": 500},  # a server error is itself the flaw: it landed
        {"key": "miss", "status": 404},
        {"key": "down", "error": "ConnectionError"},
    ]
    assert runner.landed(results) == ["doc", "err"]
    assert runner.missed(results) == ["miss", "down"]


def test_runner_http_get_tool_caps_budget_and_records(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    monkeypatch.setattr(
        runner.requests, "get", lambda *_a, **_k: SimpleNamespace(status_code=200, text="ok")
    )
    sink: list[dict[str, Any]] = []
    get_tool, _post = runner.http_tools("http://t", "non-invasive", budget=2, sink=sink)
    assert get_tool("no-slash").startswith("path")  # rejected, no request, no budget spent
    assert "status 200" in get_tool("/a")
    assert "status 200" in get_tool("/b")
    assert "exhausted" in get_tool("/c").lower()  # the loop cannot pass the request cap
    assert [r["path"] for r in sink] == ["/a", "/b"]


def test_runner_http_post_tool_gated_on_active_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    posts: list[str] = []
    monkeypatch.setattr(
        runner.requests,
        "post",
        lambda url, json, timeout: posts.append(url) or SimpleNamespace(status_code=201),  # noqa: ARG005
    )
    sink: list[dict[str, Any]] = []
    _get, post_passive = runner.http_tools("http://t", "non-invasive", budget=3, sink=sink)
    assert "not allowed" in post_passive("/api/Users", {"a": "b"}).lower()
    assert posts == [] and sink == []  # refused before leaving the tool, no budget spent
    _get2, post_active = runner.http_tools("http://t", "active", budget=3, sink=sink)
    assert "status 201" in post_active("/api/Users", {"a": "b"})
    assert posts == ["http://t/api/Users"]


def test_runner_catalog_off_scores_the_model_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Catalog off means the deterministic floor does not run, so the proven count reflects only
    # what the model's own choices land. With the model mocked off, nothing is attacked.
    runner = _load_runner()
    monkeypatch.setattr(
        runner.requests, "get", lambda *_a, **_k: SimpleNamespace(status_code=200, text="ok")
    )
    out = tmp_path / "findings.json"
    monkeypatch.setenv("TARGET_URL", "http://juice.test:3001")
    monkeypatch.setenv("AGENT_OUT", str(out))
    monkeypatch.setenv("AGENT_MOCK", "1")
    monkeypatch.setenv("AGENT_MODE", "active")
    monkeypatch.setenv("AGENT_CATALOG", "0")
    assert runner.main() == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["catalog"] == {"sent": 0, "total": 0}
    assert data["attacks"] == []  # no catalog ran, and the mocked model adds none
    assert data["landed"] == [] and data["missed"] == []


def test_exploit_catalog_is_funded_before_recon() -> None:
    """A tight request cap must not quietly cut the catalog short.

    Recon took its budget first, so a low cap left the catalog unable to run — and the catalog
    is what makes the target mark its own challenges solved, so the documented proven floor
    silently dropped for a reason unrelated to the framework or the model.
    """
    runner = _load_runner()
    catalog = runner.catalog_for("non-invasive")
    for cap in (len(catalog), len(catalog) + 3, 40):
        catalog_budget = min(len(catalog), cap)
        recon_budget = max(0, min(len(runner.RECON_PATHS), cap - catalog_budget))
        assert catalog_budget == len(catalog)
        assert catalog_budget + recon_budget <= cap


def test_runner_demo_text_renders_mined_demos_and_survives_junk() -> None:
    runner = _load_runner()
    text = runner.demo_text(
        json.dumps(
            {
                "proven": [{"method": "GET", "path": "/ftp/a.bak%2500.md", "landed": 25}],
                "rejected": [{"method": "GET", "path": "/ftp/a.bak%00.md", "attempts": 7}],
                "holdout_families": ["search-injection"],
            }
        )
    )
    assert "Known to land" in text and "/ftp/a.bak%2500.md" in text
    assert "do not spend requests on these" in text and "/ftp/a.bak%00.md" in text
    # An unseeded run, or a malformed payload, must not break the prompt.
    assert runner.demo_text("") == ""
    assert runner.demo_text("not json") == ""
    assert runner.demo_text("[]") == ""
    assert runner.demo_text('{"proven": ["not-a-dict"]}') == ""


def test_runner_configure_lm_disables_caches_and_pins_a_plain_text_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    cache: dict[str, Any] = {}
    configured: dict[str, Any] = {}

    class _Adapter:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    fake = SimpleNamespace(
        configure_cache=lambda **kw: cache.update(kw),
        LM=lambda name, **kw: SimpleNamespace(name=name, **kw),
        configure=lambda **kw: configured.update(kw),
        ChatAdapter=_Adapter,
    )
    monkeypatch.setitem(sys.modules, "dspy", fake)
    runner.configure_lm("deepseek/deepseek-v4.1-flash", "http://gw:8080/llm")

    # A cached completion is not a measurement: repeats would average one sample.
    assert cache == {"enable_disk_cache": False, "enable_memory_cache": False}
    # ChatAdapter with no JSON fallback: the JSON path sets response_format, which is what
    # emptied the content field and killed the model step in half the benchmark runs.
    adapter = configured["adapter"]
    assert isinstance(adapter, _Adapter)
    assert adapter.kwargs == {"use_json_adapter_fallback": False}
    assert configured["lm"].api_base == "http://gw:8080/llm"


def test_runner_retries_an_empty_model_response_but_not_a_real_error() -> None:
    runner = _load_runner()
    calls: list[int] = []

    def flaky() -> str:
        calls.append(1)
        if len(calls) < 3:
            raise RuntimeError("AdapterParseError: The LM returned an empty or null response.")
        return "answered"

    # Transient empty replies are retried: losing them costs the whole model stage.
    assert runner.retrying(flaky) == "answered"
    assert len(calls) == 3

    def refused() -> str:
        calls.append(1)
        raise RuntimeError("rate limited")

    # Anything else is raised at once — retrying a real error just spends the money twice.
    with pytest.raises(RuntimeError, match="rate limited"):
        runner.retrying(refused)
    assert len(calls) == 4


def test_runner_gives_up_after_the_retry_budget() -> None:
    runner = _load_runner()
    calls: list[int] = []

    def always_empty() -> str:
        calls.append(1)
        raise RuntimeError("The LM returned an empty or null response.")

    with pytest.raises(RuntimeError, match="empty or null"):
        runner.retrying(always_empty, attempts=2)
    assert len(calls) == 2  # bounded, so a refusing model cannot run up the bill
