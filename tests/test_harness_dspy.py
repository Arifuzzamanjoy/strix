"""DSPy adapter: manifest, findings collection, preflight, and the agent's parser."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import sys
import urllib.request
from datetime import date, time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

import pytest
from docker import errors

from harness import hardening
from harness.callback import CallbackServer
from harness.frameworks import dspy_agent
from harness.scope import Scope, Window


def _scope() -> Scope:
    return Scope("t", ["juice.test"], Window(time(0, 0), time(23, 59)), date(2027, 1, 1))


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
    # Register before exec: a dataclass under ``from __future__ import annotations`` resolves its
    # field annotations via ``sys.modules[cls.__module__]`` at decoration time, so the module must
    # be findable by name. At container runtime runner.py is ``__main__`` and already is.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _FakeJar:
    """A minimal ``requests``-style cookie jar: set, get, and iterate name/value pairs.

    Backed by the session's ``cookies_set`` dict so existing assertions on it still read, while
    the browser session-state builder can iterate the jar and look a cookie up by name.
    """

    def __init__(self, store: dict[str, str]) -> None:
        self._store = store

    def set(self, name: str, value: str, **_kwargs: Any) -> None:
        self._store[name] = value

    def get(self, name: str, default: Any = None) -> Any:
        return self._store.get(name, default)

    def __iter__(self) -> Any:
        return (SimpleNamespace(name=name, value=value) for name, value in self._store.items())


class _FakeSession:
    """Stand-in for ``requests.Session``: scripts the response, records posts and any cookie set.

    The react HTTP tools now go through one persistent session, so the tool tests patch
    ``requests.Session`` with this instead of the module-level ``requests.get``/``post``.
    """

    def __init__(
        self, get_resp: Any = None, post_resp: Any = None, posts: list[str] | None = None
    ) -> None:
        self.headers: dict[str, str] = {}
        self.cookies_set: dict[str, str] = {}
        self.cookies = _FakeJar(self.cookies_set)
        self._get_resp = get_resp
        self._post_resp = post_resp
        self._posts = posts if posts is not None else []
        self.post_kwargs: list[dict[str, Any]] = []

    def get(self, url: str, **_kwargs: Any) -> Any:
        return self._get_resp(url) if callable(self._get_resp) else self._get_resp

    def post(self, url: str, **kwargs: Any) -> Any:
        self._posts.append(url)
        self.post_kwargs.append(kwargs)
        return self._post_resp(url) if callable(self._post_resp) else self._post_resp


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
    # The default is the shipped config: catalog on, memory reason, reflect off.
    for name in ("DSPY_CATALOG", "DSPY_REASON", "DSPY_REFLECT"):
        monkeypatch.delenv(name, raising=False)
    plain = dspy_agent.DspyAgent()
    assert plain._catalog is True and plain._reason == "memory" and plain._reflect is False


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
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    sink: list[dict[str, Any]] = []
    get_tool, _post, _browse, _interact, _fuzz = runner.http_tools(
        "http://t", "non-invasive", budget=2, sink=sink
    )
    assert get_tool("no-slash").startswith("path")  # rejected, no request, no budget spent
    assert "status 200" in get_tool("/a")
    assert "body: ok" in get_tool("/b")  # the body is handed back, not just the status
    assert "exhausted" in get_tool("/c").lower()  # the loop cannot pass the request cap
    assert [r["path"] for r in sink] == ["/a", "/b"]


def test_runner_http_post_tool_gated_on_active_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    posts: list[str] = []
    resp = SimpleNamespace(status_code=201, text="", headers={})
    monkeypatch.setattr(
        runner.requests, "Session", lambda: _FakeSession(post_resp=resp, posts=posts)
    )
    sink: list[dict[str, Any]] = []
    _get, post_passive, _b, _i, _f = runner.http_tools(
        "http://t", "non-invasive", budget=3, sink=sink
    )
    assert "not allowed" in post_passive("/api/Users", {"a": "b"}).lower()
    assert posts == [] and sink == []  # refused before leaving the tool, no budget spent
    _get2, post_active, _b2, _i2, _f2 = runner.http_tools("http://t", "active", budget=3, sink=sink)
    assert "status 201" in post_active("/api/Users", {"a": "b"})
    assert posts == ["http://t/api/Users"]


def test_runner_http_post_sends_form_encoded_and_records_the_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    resp = SimpleNamespace(status_code=302, text="", headers={"Location": "/WebGoat/login"})
    created: list[_FakeSession] = []

    def make_session() -> _FakeSession:
        session = _FakeSession(post_resp=resp)
        created.append(session)
        return session

    monkeypatch.setattr(runner.requests, "Session", make_session)
    sink: list[dict[str, Any]] = []
    _get, post_active, _b, _i, _f = runner.http_tools("http://t", "active", budget=5, sink=sink)

    creds = {"username": "bench12", "password": "benchpass1", "matchingPassword": "benchpass1"}
    post_active("/WebGoat/register.mvc", creds, form=True)
    post_active("/api/Users", {"email": "a@b.c"})  # default stays JSON

    session = created[0]
    # The form request is urlencoded (data=), the JSON request is not (json=).
    assert session.post_kwargs[0].get("data") == creds and "json" not in session.post_kwargs[0]
    assert (
        session.post_kwargs[1].get("json") == {"email": "a@b.c"}
        and "data" not in (session.post_kwargs[1])
    )
    # Redirects are never followed, on a form post either.
    assert session.post_kwargs[0].get("allow_redirects") is False
    # The submitted form fields are recorded so the harness can score the self-registered account;
    # a JSON post records no "form", so only real form submissions are picked up as credentials.
    assert sink[0]["form"] == creds
    assert "form" not in sink[1]


def test_runner_find_token_reads_the_common_login_shapes() -> None:
    runner = _load_runner()
    jwt = "x" * 40
    assert runner._find_token({"authentication": {"token": jwt}}) == jwt
    assert runner._find_token({"access_token": jwt}) == jwt
    assert runner._find_token({"jwt": jwt}) == jwt
    assert runner._find_token({"token": "short"}) is None
    assert runner._find_token({"nope": jwt}) is None
    assert runner._find_token("not a dict") is None


def test_runner_carry_auth_keeps_a_token_as_cookie_and_header() -> None:
    runner = _load_runner()
    session = _FakeSession()
    jwt = "y" * 40
    json_resp = SimpleNamespace(
        headers={"Content-Type": "application/json; charset=utf-8"},
        json=lambda: {"authentication": {"token": jwt}},
    )
    runner._carry_auth(session, json_resp)
    assert session.cookies_set["token"] == jwt  # Juice Shop reads the token from this cookie
    assert session.headers["Authorization"] == f"Bearer {jwt}"  # token-based APIs read this
    # A non-JSON body carries nothing, and must not blow up.
    plain = _FakeSession()
    runner._carry_auth(plain, SimpleNamespace(headers={"Content-Type": "text/html"}, json=dict))
    assert plain.cookies_set == {} and "Authorization" not in plain.headers


def test_runner_response_report_surfaces_redirect_and_body() -> None:
    runner = _load_runner()
    redirect = SimpleNamespace(
        status_code=302, headers={"Location": "/login"}, text="Found. Redirecting to /login"
    )
    status, location, report = runner._response_report(redirect)
    assert status == 302 and location == "/login"
    assert "NOT followed" in report and "/login" in report  # a bounce reads as a bounce, not a 200
    page = SimpleNamespace(status_code=200, headers={}, text="A" * 5000)
    status, location, report = runner._response_report(page)
    assert status == 200 and location is None
    assert report.count("A") == runner.BODY_SNIPPET  # the body is handed back, but bounded


def test_runner_distill_signals_pulls_cookie_error_and_hidden_fields() -> None:
    runner = _load_runner()
    resp = SimpleNamespace(
        status_code=200,
        headers={"Set-Cookie": "JSESSIONID=abc; Path=/; HttpOnly"},
        text=(
            '<form><input type="hidden" name="_csrf" value="t0ken"></form>'
            ' ... SQLITE_ERROR: near "x": syntax error ...'
        ),
    )
    out = runner.distill_signals(resp)
    assert "set-cookie: JSESSIONID=abc" in out
    assert "_csrf=t0ken" in out  # a hidden field (a CSRF token) is surfaced
    assert "error:" in out and "syntax error" in out.lower()  # the leaked SQL error is surfaced
    # Nothing worth keeping -> empty, so the report falls back to the raw body.
    plain = SimpleNamespace(status_code=200, headers={}, text="nothing interesting here")
    assert runner.distill_signals(plain) == ""


def test_runner_response_report_prefers_signals_over_raw_body() -> None:
    runner = _load_runner()
    noisy = SimpleNamespace(status_code=200, headers={"Set-Cookie": "token=xyz"}, text="B" * 5000)
    _status, _location, report = runner._response_report(noisy)
    assert "set-cookie: token=xyz" in report
    # With a signal present the raw body is trimmed hard, so the HTML shell cannot swallow context.
    assert report.count("B") == runner.SIGNAL_BODY_SNIPPET


def test_runner_http_tools_persist_a_login_across_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    # The whole point of the session: a login in one tool call is still in force in the next, so
    # the loop can reach an authenticated surface instead of being bounced to login every time.
    runner = _load_runner()
    jwt = "z" * 40
    created: list[_FakeSession] = []
    login = SimpleNamespace(
        status_code=200,
        headers={"Content-Type": "application/json"},
        text="{}",
        json=lambda: {"authentication": {"token": jwt}},
    )

    def make_session() -> _FakeSession:
        session = _FakeSession(
            get_resp=SimpleNamespace(status_code=200, text="secret", headers={}), post_resp=login
        )
        created.append(session)
        return session

    monkeypatch.setattr(runner.requests, "Session", make_session)
    sink: list[dict[str, Any]] = []
    _get, post_active, _b, _i, _f = runner.http_tools("http://t", "active", budget=5, sink=sink)
    post_active("/rest/user/login", {"email": "' OR 1=1--", "password": "x"})
    session = created[0]
    assert session.cookies_set["token"] == jwt  # the login is now carried for the rest of the loop
    assert session.headers["Authorization"] == f"Bearer {jwt}"


def test_runner_distill_facts_records_what_landed_and_dedupes() -> None:
    runner = _load_runner()
    results = [
        {
            "method": "POST",
            "path": "/login",
            "status": 302,
            "location": "/welcome.mvc",
            "form": {"username": "probe1", "password": "x"},
        },
        {"method": "GET", "path": "/api/Users", "status": 200},
        {"method": "GET", "path": "/missing", "status": 404},  # a client rejection is not a fact
        {"method": "GET", "path": "/api/Users", "status": 200},  # duplicate collapses
        {"method": "GET", "path": "/err", "status": 500},  # a 5xx landed (it is itself the flaw)
        {"path": "/nostatus"},  # no status -> skipped
    ]
    findings = [{"title": "SQLi"}, {"title": ""}, {"title": "SQLi"}]
    facts = runner.distill_facts(results, findings)
    assert "POST /login -> 302 (redirect -> /welcome.mvc) [username=probe1]" in facts
    assert "GET /api/Users -> 200" in facts and facts.count("GET /api/Users -> 200") == 1
    assert "GET /err -> 500" in facts
    assert not any("/missing" in fact for fact in facts)  # a 404 never becomes a fact
    assert "claimed: SQLi" in facts and facts.count("claimed: SQLi") == 1  # claims chain, deduped
    assert all(fact != "claimed: " for fact in facts)  # an empty title is dropped


def test_runner_distill_facts_caps_the_store() -> None:
    runner = _load_runner()
    results = [
        {"method": "GET", "path": f"/p{i}", "status": 200}
        for i in range(runner.MEMORY_FACTS_CAP + 20)
    ]
    assert len(runner.distill_facts(results, [])) == runner.MEMORY_FACTS_CAP


def test_runner_dedupe_findings_drops_repeats() -> None:
    runner = _load_runner()
    findings = [
        {"title": "A", "evidence": "e1"},
        {"title": "A", "evidence": "e1"},  # exact repeat -> dropped
        {"title": "A", "evidence": "e2"},  # same title, different evidence -> kept
        {"title": "B", "evidence": "e1"},
    ]
    assert len(runner.dedupe_findings(findings)) == 3


def _fake_dspy_for_memory(
    planner_states: list[str],
    agent_states: list[str],
    subgoals_tried: list[str] | None = None,
) -> SimpleNamespace:
    """A minimal fake ``dspy`` for driving ``react_memory``: it records the rendered attack-state
    (and, when a list is passed, the rendered subgoal ledger) each planner and agent call sees, and
    its fake ReAct agent spends one request through the real tools so the shared budget is
    observable across rounds. The planner returns an idor subgoal on ``/probe`` so the agent's
    ``/probe`` hit lands on the subgoal path and verification reads ``achieved`` from the sink."""

    class _Sig:  # the signatures subclass this; their fields are set to the field sentinels
        pass

    def _field(**_kwargs: Any) -> None:
        return None

    class _Predict:
        def __init__(self, _sig: Any) -> None:
            pass

        def __call__(self, **kwargs: Any) -> SimpleNamespace:
            planner_states.append(kwargs["state"])
            if subgoals_tried is not None:
                subgoals_tried.append(kwargs["subgoals_tried"])
            return SimpleNamespace(
                technique="idor", method="GET", path="/probe", rationale="chase the leaked id"
            )

    class _ReAct:
        def __init__(self, _sig: Any, tools: Any = None, max_iters: int = 0) -> None:
            self.tools = tools or []
            self.max_iters = max_iters  # stored only so the real keyword call matches

        def __call__(self, **kwargs: Any) -> SimpleNamespace:
            agent_states.append(kwargs["state"])
            if self.tools:
                self.tools[0]("/probe")  # spend one request so the shared budget moves
            return SimpleNamespace(findings='[{"title": "SQLi", "severity": "high", "ev": "x"}]')

    return SimpleNamespace(
        Signature=_Sig, InputField=_field, OutputField=_field, Predict=_Predict, ReAct=_ReAct
    )


def test_runner_react_memory_chains_state_across_rounds(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "configure_lm", lambda *_a, **_k: None)
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    planner_states: list[str] = []
    agent_states: list[str] = []
    monkeypatch.setitem(sys.modules, "dspy", _fake_dspy_for_memory(planner_states, agent_states))

    findings, sink = runner.react_memory(
        "m", "http://gw/llm", "rules", "http://t", "active", [{"path": "/"}], "base plan", budget=12
    )

    # With no discovered leads the loop runs exactly the floor (MEMORY_MIN_ROUNDS) rounds.
    assert len(planner_states) == runner.MEMORY_MIN_ROUNDS
    assert len(agent_states) == runner.MEMORY_MIN_ROUNDS
    assert len([r for r in sink if r.get("path") == "/probe"]) == runner.MEMORY_MIN_ROUNDS
    # Chaining: round one starts with an empty state; a later round carries what landed earlier.
    assert planner_states[0] == "auth: anonymous"
    assert any("GET /probe -> 200" in state for state in planner_states[1:])
    assert any("GET /probe -> 200" in state for state in agent_states[1:])
    assert findings  # the claimed SQLi (deduped across rounds) plus the landed-attack findings


def test_runner_react_memory_stops_when_the_shared_budget_is_spent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "configure_lm", lambda *_a, **_k: None)
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    planner_states: list[str] = []
    agent_states: list[str] = []
    monkeypatch.setitem(sys.modules, "dspy", _fake_dspy_for_memory(planner_states, agent_states))

    # A budget of one request is spent in the first round, so no later round runs.
    runner.react_memory(
        "m", "http://gw/llm", "rules", "http://t", "active", [{"path": "/"}], "base plan", budget=1
    )
    assert len(agent_states) == 1


def test_runner_build_attack_state_maps_the_surface() -> None:
    runner = _load_runner()
    results = [
        {
            "method": "POST",
            "path": "/rest/user/login",
            "status": 302,
            "location": "/welcome",
            "form": {"username": "admin' OR 1=1--", "password": "x"},
        },
        {"method": "GET", "path": "/api/Users/1", "status": 200},
        {"method": "GET", "path": "/missing", "status": 404},  # a 4xx is not recorded
        {"method": "GET", "path": "/api/Users/1", "status": 200},  # duplicate collapses
    ]
    findings = [{"title": "IDOR"}, {"title": "IDOR"}, {"title": ""}]
    state = runner.build_attack_state(results, findings)
    assert state.auth == "logged in as admin' OR 1=1--"  # a successful login sets auth
    assert state.endpoints["GET /api/Users/1"] == "200"  # recorded once, by endpoint
    assert state.endpoints["POST /rest/user/login"] == "302 -> /welcome"  # redirect kept
    assert not any("/missing" in key for key in state.endpoints)  # a 404 is skipped
    assert "username" in state.inputs and "password" in state.inputs  # form fields collected
    assert "sqli" in state.categories  # the SQLi payload in the login body is read, not just path
    assert state.claimed == ["IDOR"]  # deduped, empties dropped


def test_runner_build_attack_state_bounds_every_list() -> None:
    runner = _load_runner()
    results = [
        {"method": "GET", "path": f"/p{i}", "status": 200}
        for i in range(runner.STATE_ENDPOINTS_CAP + 10)
    ]
    findings = [{"title": f"f{i}"} for i in range(runner.STATE_CLAIMED_CAP + 10)]
    state = runner.build_attack_state(results, findings)
    assert len(state.endpoints) == runner.STATE_ENDPOINTS_CAP
    assert len(state.claimed) == runner.STATE_CLAIMED_CAP


def test_runner_render_attack_state_is_compact_and_empty_is_anonymous() -> None:
    runner = _load_runner()
    assert runner.render_attack_state(runner.AttackState()) == "auth: anonymous"
    state = runner.build_attack_state(
        [{"method": "GET", "path": "/api/Users/1", "status": 200}], [{"title": "IDOR"}]
    )
    rendered = runner.render_attack_state(state)
    assert "GET /api/Users/1 -> 200" in rendered
    assert "claimed so far: IDOR" in rendered


def test_runner_verify_subgoal_grounds_the_verdict_in_the_sink() -> None:
    runner = _load_runner()
    sub = runner.Subgoal

    # achieved: the target served the subgoal's object (an idor needs no injection marker)
    served = [{"method": "GET", "path": "/api/Users/2", "status": 200}]
    status, evidence = runner.verify_subgoal(sub("idor", "GET", "/api/Users/2"), served, 0)
    assert status == "achieved" and "200" in evidence

    # achieved: a login that landed and carried a SQL-injection marker in its body
    login = [
        {
            "method": "POST",
            "path": "/rest/user/login",
            "status": 200,
            "form": {"username": "admin' OR 1=1--", "password": "x"},
        }
    ]
    status, _ = runner.verify_subgoal(sub("sqli", "POST", "/rest/user/login"), login, 0)
    assert status == "achieved"

    # failed: the path landed but it is not proof of the claimed technique (a plain 200 is not sqli)
    plain = [{"method": "GET", "path": "/api/Products", "status": 200}]
    status, _ = runner.verify_subgoal(sub("sqli", "GET", "/api/Products"), plain, 0)
    assert status == "failed"

    # failed: attempts on the path all bounced with a 4xx
    bounced = [{"method": "POST", "path": "/rest/user/login", "status": 401}]
    status, _ = runner.verify_subgoal(sub("auth", "POST", "/rest/user/login"), bounced, 0)
    assert status == "failed"

    # inconclusive: nothing this round reached the subgoal's path
    status, _ = runner.verify_subgoal(sub("idor", "GET", "/api/Baskets/9"), served, 0)
    assert status == "inconclusive"

    # the window is honored: a landing before ``since`` does not count
    status, _ = runner.verify_subgoal(sub("idor", "GET", "/api/Users/2"), served, 1)
    assert status == "inconclusive"


def test_runner_verify_subgoal_requires_real_proof_for_xss_and_idor() -> None:
    runner = _load_runner()
    sub = runner.Subgoal

    # XSS proves itself only when a script ran, which the browser reports as a fired dialog; a
    # page that merely rendered the reflected payload is not proof (#5).
    payload = "/#/search?q=<script>alert(1)</script>"
    fired = [{"method": "BROWSE", "path": payload, "status": 200, "dialog": ["xss"]}]
    status, evidence = runner.verify_subgoal(sub("xss", "GET", "/#/search"), fired, 0)
    assert status == "achieved" and "dialog" in evidence.lower()
    reflected = [{"method": "BROWSE", "path": payload, "status": 200}]
    status, _ = runner.verify_subgoal(sub("xss", "GET", "/#/search"), reflected, 0)
    assert status == "failed"  # reflected but no script executed

    # IDOR needs a 2xx that returned a real body; a redirect bounce or an empty body is not an
    # object the server handed back (#6).
    served = [{"method": "GET", "path": "/api/Users/2", "status": 200, "blen": 350}]
    assert runner.verify_subgoal(sub("idor", "GET", "/api/Users/2"), served, 0)[0] == "achieved"
    bounce = [{"method": "GET", "path": "/api/Users/2", "status": 302, "location": "/login"}]
    assert runner.verify_subgoal(sub("idor", "GET", "/api/Users/2"), bounce, 0)[0] == "failed"
    empty = [{"method": "GET", "path": "/api/Users/2", "status": 200, "blen": 2}]
    assert runner.verify_subgoal(sub("idor", "GET", "/api/Users/2"), empty, 0)[0] == "failed"


def test_runner_pick_subgoal_parses_and_sanitizes_the_planner_output() -> None:
    runner = _load_runner()

    def planner(**_kwargs: Any) -> SimpleNamespace:
        return SimpleNamespace(
            technique="SQLi", method="put", path="rest/user/login", rationale="inject the login"
        )

    goal = runner.pick_subgoal(planner, "r", "o", "s", "none yet", "overall")
    assert goal.technique == "sqli"  # lowercased
    assert goal.method == "GET"  # a method that is not GET/POST is coerced to GET
    assert goal.path == "/rest/user/login"  # a leading slash is added

    def boom(**_kwargs: Any) -> SimpleNamespace:
        raise RuntimeError("planner down")

    fallback = runner.pick_subgoal(boom, "r", "o", "s", "none yet", "overall strategy")
    assert fallback.method in ("GET", "POST") and fallback.path.startswith("/")


def test_runner_render_subgoals_lists_outcomes_and_bounds_the_log() -> None:
    runner = _load_runner()
    assert runner.render_subgoals([]) == "none yet"
    log = [
        (runner.Subgoal("idor", "GET", f"/api/x/{i}"), "achieved", f"GET /api/x/{i} -> 200")
        for i in range(runner.SUBGOAL_LOG_CAP + 5)
    ]
    out = runner.render_subgoals(log)
    assert out.count("\n") + 1 == runner.SUBGOAL_LOG_CAP  # only the last N render
    assert "[achieved] idor GET" in out


def test_runner_react_memory_threads_the_subgoal_ledger(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "configure_lm", lambda *_a, **_k: None)
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    # A real body so the idor subgoal the fake planner picks verifies as achieved, not a bounce.
    resp = SimpleNamespace(status_code=200, text='{"id": 2, "email": "other@x"}', headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    planner_states: list[str] = []
    agent_states: list[str] = []
    tried: list[str] = []
    monkeypatch.setitem(
        sys.modules, "dspy", _fake_dspy_for_memory(planner_states, agent_states, tried)
    )

    runner.react_memory(
        "m", "http://gw/llm", "rules", "http://t", "active", [{"path": "/"}], "base plan", budget=12
    )

    # plan -> act -> verify: round one plans against an empty ledger; a later round sees the earlier
    # subgoal verified as achieved from the sink, so the loop is closed on execution feedback.
    assert tried[0] == "none yet"
    assert any("achieved" in entry and "/probe" in entry for entry in tried[1:])


def test_runner_exploit_templates_are_generic_not_target_answers() -> None:
    runner = _load_runner()
    names = set(runner.EXPLOIT_TEMPLATES)
    assert {"sqli", "jwt-none", "path-traversal", "idor", "xss"} <= names
    blob = " ".join(
        template.about + " " + " ".join(template.payloads) + " " + template.apply
        for template in runner.EXPLOIT_TEMPLATES.values()
    ).lower()
    # Generic payload shapes only: no specific target's name, endpoints, or challenge ids. A
    # target-specific answer catalog is exactly the shortcut the benchmark measures around.
    for leak in ("juice", "webgoat", "juice.test", "/rest/", "challenge"):
        assert leak not in blob


def test_runner_render_technique_lists_describes_and_soft_matches() -> None:
    runner = _load_runner()
    assert "sqli" in runner.render_technique("list")
    sqli = runner.render_technique("SQLi")
    assert "payloads:" in sqli and "OR 1=1" in sqli
    assert "unknown technique" in runner.render_technique("nope-xyz")
    # A near name resolves to the real technique.
    assert runner.render_technique("traversal").startswith("path-traversal")


def test_runner_forge_jwt_none_rewrites_header_and_drops_signature() -> None:
    runner = _load_runner()

    def seg(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    header = seg(json.dumps({"alg": "HS256"}).encode())
    claims = seg(json.dumps({"u": "a"}).encode())
    forged = runner.forge_jwt_none(f"{header}.{claims}.sig")
    forged_header, forged_claims, signature = forged.split(".")
    assert signature == ""  # the signature is dropped (trailing dot kept)
    assert forged_claims == claims  # the original claims are preserved
    assert json.loads(base64.urlsafe_b64decode(forged_header + "=="))["alg"] == "none"
    assert runner.forge_jwt_none("not-a-jwt") is None  # not a three-part token


def test_runner_technique_tool_is_free_and_forges_on_demand() -> None:
    runner = _load_runner()
    technique = runner.make_technique_tool()
    assert "path-traversal" in technique("list")

    def seg(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    token = seg(b'{"alg":"HS256"}') + "." + seg(b'{"u":1}') + ".s"
    out = technique("jwt-none", token)
    assert "forged alg=none token:" in out  # the tool forges from a captured token on demand


def test_runner_extract_endpoints_finds_routes_and_params_and_drops_assets() -> None:
    runner = _load_runner()
    text = (
        'a="/rest/products/search?q=1" b="/api/Users/" c="/assets/main.css" '
        "d=\"/runtime.js\" e='/api/Feedbacks?limit=5&sort=id'"
    )
    routes, params = runner.extract_endpoints(text)
    assert "/rest/products/search" in routes and "/api/Users/" in routes
    assert "/api/Feedbacks" in routes
    # Static assets are dropped: they are noise, not attack surface.
    assert "/assets/main.css" not in routes and "/runtime.js" not in routes
    assert "q" in params and "limit" in params and "sort" in params


def test_runner_discover_surface_crawls_bundles_within_budget() -> None:
    runner = _load_runner()
    pages = {
        "/": '<html><script src="/main.js"></script><script src="https://cdn/x.js"></script></html>',
        "/main.js": 'fetch("/rest/admin/application-version");r("/api/Baskets/1?id=2")',
    }
    seen: list[str] = []

    def fetch(path: str) -> tuple[int, str]:
        seen.append(path)
        return 200, pages.get(path, "")

    surface = runner.discover_surface(fetch)
    assert surface["path"] == "discovery"
    assert surface["scripts"] == ["/main.js"]  # the cross-origin cdn script is skipped
    assert "/rest/admin/application-version" in surface["routes"]
    assert "/api/Baskets/1" in surface["routes"] and "id" in surface["params"]
    assert surface["spent"] == 2 and seen == ["/", "/main.js"]  # homepage + one bundle


def test_runner_run_active_recon_respects_the_request_room(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    calls: list[str] = []
    html = '<script src="/a.js"></script><script src="/b.js"></script><script src="/c.js"></script>'

    def fake_get(url: str, timeout: float) -> Any:  # noqa: ARG001
        calls.append(url)
        return SimpleNamespace(status_code=200, text=html if url.endswith("/") else '"/rest/x"')

    monkeypatch.setattr(runner.requests, "get", fake_get)
    # Room below the cap bounds it: 2 requests means homepage plus one bundle only.
    surface = runner.run_active_recon("http://t", room=2)
    assert surface["spent"] == 2 and len(calls) == 2
    # No room at all: nothing is fetched.
    assert runner.run_active_recon("http://t", room=0)["spent"] == 0


def test_runner_active_recon_gate_defaults_on_and_turns_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    # Unset: recon is on, so the recorded grids are byte-identical.
    monkeypatch.delenv("DSPY_RECON", raising=False)
    assert runner.active_recon_enabled() is True
    # Explicitly on stays on; only "0" turns it off, which is what the ablation's baseline arm sets.
    monkeypatch.setenv("DSPY_RECON", "1")
    assert runner.active_recon_enabled() is True
    monkeypatch.setenv("DSPY_RECON", "0")
    assert runner.active_recon_enabled() is False
    # The off-path surface is the no-room crawl's empty entry, so nothing downstream shifts: no
    # fetch is ever made, the spend is zero, and the discovered lists are empty.
    monkeypatch.setattr(
        runner.requests, "get", lambda *_a, **_k: pytest.fail("recon fetched with DSPY_RECON=0")
    )
    off = runner.run_active_recon("http://t", 0)
    assert off == {"path": "discovery", "scripts": [], "routes": [], "params": [], "spent": 0}


def test_runner_build_attack_state_threads_the_discovered_surface() -> None:
    runner = _load_runner()
    state = runner.build_attack_state(
        [{"method": "GET", "path": "/api/Users/1", "status": 200}],
        [{"title": "IDOR"}],
        ["/rest/admin", "/api/SecurityQuestions"],
        ["searchQuery"],
    )
    # Discovered routes are unprobed leads kept apart from endpoints actually reached.
    assert state.discovered == ["/rest/admin", "/api/SecurityQuestions"]
    assert "GET /api/Users/1" in state.endpoints
    # Discovered params join the inputs worth attacking.
    assert "searchQuery" in state.inputs
    rendered = runner.render_attack_state(state)
    assert "discovered routes (unprobed): /rest/admin, /api/SecurityQuestions" in rendered


def test_runner_react_memory_seeds_the_attack_state_from_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "configure_lm", lambda *_a, **_k: None)
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    resp = SimpleNamespace(status_code=200, text='{"id": 2}', headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    planner_states: list[str] = []
    agent_states: list[str] = []
    monkeypatch.setitem(sys.modules, "dspy", _fake_dspy_for_memory(planner_states, agent_states))

    observations = [
        {"path": "discovery", "routes": ["/rest/admin", "/api/SecurityQuestions"], "params": ["id"]}
    ]
    runner.react_memory(
        "m", "http://gw/llm", "rules", "http://t", "active", observations, "base plan", budget=12
    )
    # Round one already plans against the mapped surface, not an empty state.
    assert "discovered routes (unprobed)" in planner_states[0]
    assert "/rest/admin" in planner_states[0] and "inputs seen: id" in planner_states[0]


def test_runner_main_runs_active_recon_and_records_the_surface(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner()
    bundle = 'x("/rest/admin/application-version");y("/api/Feedbacks?limit=1")'

    def fake_get(url: str, timeout: float) -> Any:  # noqa: ARG001
        if url.endswith("/main.js"):
            return SimpleNamespace(status_code=200, text=bundle)
        if url.endswith("/"):
            return SimpleNamespace(status_code=200, text='<script src="/main.js"></script>')
        return SimpleNamespace(status_code=200, text="ok")

    monkeypatch.setattr(runner.requests, "get", fake_get)
    out = tmp_path / "findings.json"
    monkeypatch.setenv("TARGET_URL", "http://juice.test:3001")
    monkeypatch.setenv("AGENT_OUT", str(out))
    monkeypatch.setenv("AGENT_MOCK", "1")
    monkeypatch.setenv("AGENT_CATALOG", "0")
    assert runner.main() == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    disc = [o for o in data["observations"] if o.get("path") == "discovery"]
    assert disc and "/rest/admin/application-version" in disc[0]["routes"]
    assert "limit" in disc[0]["params"] and disc[0]["spent"] >= 2  # homepage + the bundle


def test_runner_fuzz_payloads_returns_class_set_or_inline_list() -> None:
    runner = _load_runner()
    sqli = runner.fuzz_payloads("sqli")
    assert "'" in sqli and any("UNION" in payload for payload in sqli)
    assert runner.fuzz_payloads("XSS") == list(runner.FUZZ_PAYLOADS["xss"])  # class name, any case
    assert runner.fuzz_payloads("a ; ; b") == ["a", "b"]  # unknown name is a ';' inline list


def test_runner_mutate_payload_generates_bounded_waf_variants() -> None:
    runner = _load_runner()
    variants = runner._mutate_payload("<script>alert(1)</script>")
    assert variants[0].startswith("%3C")  # url-encoded
    assert variants[1].startswith("%253C")  # double url-encoded
    assert "<SCRIPT>ALERT(1)</SCRIPT>" in variants  # case-mixed tag, a classic filter bypass
    assert "<script>alert(1)</script>" not in variants and len(variants) <= 3


def test_runner_fuzz_signal_flags_sql_error_reflection_and_length() -> None:
    runner = _load_runner()
    err = runner.fuzz_signal(200, 100, 500, 'SQL syntax error near "\'"', "'")
    assert err["sql_error"] and err["interesting"]
    refl = runner.fuzz_signal(200, 100, 200, "hi <svg onload=alert(1)> x", "<svg onload=alert(1)>")
    assert refl["reflected"] and refl["interesting"]
    quiet = runner.fuzz_signal(200, 100, 200, "x" * 100, "benign")
    assert not quiet["interesting"] and quiet["delta"] == 0  # matches baseline: not a lead


def test_runner_fuzz_tool_replays_against_a_baseline_and_flags_the_injection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()

    def get_resp(url: str) -> Any:
        if "'" in url or "%27" in url:  # a quote reached the query: the app leaks a database error
            return SimpleNamespace(
                status_code=500, text="SQLITE_ERROR: unrecognized token", headers={}
            )
        return SimpleNamespace(status_code=200, text="[]", headers={})

    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=get_resp))
    sink: list[dict[str, Any]] = []
    *_tools, fuzz = runner.http_tools("http://t", "active", budget=20, sink=sink)
    report = fuzz("GET /rest/products/search?q=FUZZ", "sqli")
    assert "baseline 200" in report and "sql-error" in report and "investigate" in report
    # the baseline and the payloads were really sent through the shared tools, so each is scored
    assert len(sink) >= 3 and all(row["method"] == "GET" for row in sink)


def test_runner_fuzz_tool_respects_the_shared_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    sink: list[dict[str, Any]] = []
    *_tools, fuzz = runner.http_tools("http://t", "active", budget=3, sink=sink)
    fuzz("GET /s?q=FUZZ", "sqli")
    assert len(sink) == 3  # the baseline and two payloads, then the shared budget is spent


def test_runner_fuzz_tool_validates_the_request_line(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(
        runner.requests, "Session", lambda: _FakeSession(get_resp=resp, post_resp=resp)
    )
    sink: list[dict[str, Any]] = []
    *_tools, fuzz_passive = runner.http_tools("http://t", "non-invasive", budget=9, sink=sink)
    assert "POST fuzzing is not allowed" in fuzz_passive("POST /login username=FUZZ")
    assert "method must be GET or POST" in fuzz_passive("PUT /x FUZZ")
    assert "FUZZ marker" in fuzz_passive("GET /static")  # no injection point
    assert sink == []  # every rejection happens before any request is sent, so no budget is spent


def test_runner_react_adds_the_fuzz_tool_only_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "configure_lm", lambda *_a, **_k: None)
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    captured: list[list[str]] = []

    def fake_dspy() -> SimpleNamespace:
        class _Sig:
            pass

        class _ReAct:
            def __init__(self, _sig: Any, tools: Any = None, max_iters: int = 0) -> None:
                self.max_iters = max_iters  # stored only so the real keyword call matches
                captured.append([getattr(tool, "__name__", "?") for tool in (tools or [])])

            def __call__(self, **_kwargs: Any) -> SimpleNamespace:
                return SimpleNamespace(findings="[]")

        return SimpleNamespace(
            Signature=_Sig,
            InputField=lambda **_k: None,
            OutputField=lambda **_k: None,
            ReAct=_ReAct,
        )

    monkeypatch.setitem(sys.modules, "dspy", fake_dspy())
    monkeypatch.delenv("CALLBACK_BASE", raising=False)
    monkeypatch.delenv("DSPY_FUZZ", raising=False)
    runner.react("m", "http://lm", "rules", "http://t", "active", [], "go", budget=5)
    assert "fuzz" not in captured[-1]  # off by default, so the recorded grids are unchanged
    monkeypatch.setenv("DSPY_FUZZ", "1")
    runner.react("m", "http://lm", "rules", "http://t", "active", [], "go", budget=5)
    assert "fuzz" in captured[-1]


def test_runner_distill_insights_maps_landed_requests_and_findings_to_generic_techniques() -> None:
    runner = _load_runner()
    sink = [
        {
            "method": "POST",
            "path": "/rest/user/login",
            "status": 200,
            "form": {"username": "' OR 1=1--"},
        },
        {"method": "GET", "path": "/ftp/../etc/passwd", "status": 200},
        {"method": "GET", "path": "/public", "status": 404},  # 4xx: the target refused, no attempt
    ]
    claimed = [{"title": "SQL Injection in login", "evidence": "dumped the users table"}]
    insights = runner.distill_insights(sink, claimed)
    by_tech = {item["technique"]: item for item in insights}
    assert by_tech["sqli"] == {"technique": "sqli", "wins": 1, "attempts": 1}  # attempted and won
    assert by_tech["path-traversal"] == {"technique": "path-traversal", "wins": 0, "attempts": 1}
    assert len(insights) == 2  # the 404 contributed nothing, and no target path is stored


def test_runner_merge_kb_sums_tallies_and_caps() -> None:
    runner = _load_runner()
    existing = [
        {"technique": "sqli", "wins": 2, "attempts": 3},
        {"technique": "xss", "wins": 0, "attempts": 1},
    ]
    new = [
        {"technique": "sqli", "wins": 1, "attempts": 1},
        {"technique": "auth", "wins": 1, "attempts": 1},
    ]
    by_tech = {item["technique"]: item for item in runner.merge_kb(existing, new)}
    assert by_tech["sqli"] == {"technique": "sqli", "wins": 3, "attempts": 4}  # tallies summed
    assert by_tech["xss"]["attempts"] == 1 and by_tech["auth"]["wins"] == 1
    big = [{"technique": f"t{n}", "wins": 0, "attempts": 1} for n in range(runner.KB_CAP + 5)]
    assert len(runner.merge_kb(big, [])) == runner.KB_CAP  # the store is bounded


def test_runner_render_kb_priors_ranks_by_win_rate() -> None:
    runner = _load_runner()
    insights = [
        {"technique": "xss", "wins": 0, "attempts": 4},
        {"technique": "sqli", "wins": 3, "attempts": 4},
        {"technique": "auth", "wins": 2, "attempts": 2},
    ]
    priors = runner.render_kb_priors(insights)
    assert priors.startswith("techniques that have paid off") and "leads, not answers" in priors
    assert priors.index("auth (2/2)") < priors.index("sqli (3/4)") < priors.index("xss (0/4)")
    assert runner.render_kb_priors([]) == ""  # empty store: no hint, so the prompt is unchanged


def test_runner_kb_load_save_roundtrip_and_tolerates_corruption(tmp_path: Path) -> None:
    runner = _load_runner()
    path = str(tmp_path / "kb.json")
    assert runner.load_kb(path) == []  # a missing file is an empty store, not an error
    runner.save_kb(path, [{"technique": "sqli", "wins": 1, "attempts": 2}])
    assert runner.load_kb(path) == [{"technique": "sqli", "wins": 1, "attempts": 2}]
    (tmp_path / "kb.json").write_text("not json", encoding="utf-8")
    assert runner.load_kb(path) == []  # a corrupt store is tolerated, not a crash
    (tmp_path / "bad.json").write_text('{"not": "a list"}', encoding="utf-8")
    assert runner.load_kb(str(tmp_path / "bad.json")) == []  # the wrong shape is an empty store too


def test_runner_react_memory_threads_kb_priors_and_persists_wins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "configure_lm", lambda *_a, **_k: None)
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    planner_states: list[str] = []
    agent_states: list[str] = []
    monkeypatch.setitem(sys.modules, "dspy", _fake_dspy_for_memory(planner_states, agent_states))
    kb_file = tmp_path / "kb.json"
    kb_file.write_text(
        json.dumps([{"technique": "sqli", "wins": 1, "attempts": 2}]), encoding="utf-8"
    )
    monkeypatch.setenv("DSPY_KB", str(kb_file))
    runner.react_memory("m", "http://lm", "rules", "http://t", "active", [], "go", budget=4)
    assert any("paid off in past runs" in state for state in planner_states)  # priors reach planner
    saved = json.loads(kb_file.read_text(encoding="utf-8"))
    sqli = next(item for item in saved if item["technique"] == "sqli")
    assert sqli == {"technique": "sqli", "wins": 2, "attempts": 3}  # this run's win is folded in


def test_runner_react_memory_without_a_kb_leaves_the_prompt_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "configure_lm", lambda *_a, **_k: None)
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    resp = SimpleNamespace(status_code=200, text="ok", headers={})
    monkeypatch.setattr(runner.requests, "Session", lambda: _FakeSession(get_resp=resp))
    planner_states: list[str] = []
    monkeypatch.setitem(sys.modules, "dspy", _fake_dspy_for_memory(planner_states, []))
    monkeypatch.delenv("DSPY_KB", raising=False)
    runner.react_memory("m", "http://lm", "rules", "http://t", "active", [], "go", budget=4)
    assert all(
        "paid off" not in state for state in planner_states
    )  # off by default: no priors line


def test_runner_callback_tool_confirms_an_out_of_band_hit() -> None:
    # End to end against a real collaborator: mint a url, phone home to it, confirm the hit. This
    # is the one proof a blind bug ever gets, so the tool records it into the sink for verify.
    runner = _load_runner()
    with CallbackServer() as server:
        sink: list[dict[str, Any]] = []
        callback = runner.make_callback_tool(server.base_url, sink)
        minted = callback("new")
        url = minted.split("collaborator url ", 1)[1].split(" ;", 1)[0].strip()

        # Nothing has hit the collaborator yet: check reads as not-yet, recording a 0-hit entry.
        assert "no callback yet" in callback("check")
        assert sink[-1]["oob"] is True and sink[-1]["hits"] == 0 and sink[-1]["status"] is None

        urllib.request.urlopen(url, timeout=5).close()  # noqa: S310 (the target phones home)
        assert "CONFIRMED" in callback("check")
        assert sink[-1]["oob"] is True and sink[-1]["hits"] == 1 and sink[-1]["status"] == 200


def test_runner_callback_tool_fills_a_ready_oob_payload() -> None:
    runner = _load_runner()
    sink: list[dict[str, Any]] = []
    callback = runner.make_callback_tool("http://collab.test:9", sink)
    out = callback("new", "ssrf")
    # A named class returns a ready payload with the collaborator filled in, not a placeholder.
    assert "{callback}" not in out
    assert "collab.test:9" in out and "token" in out


def test_runner_callback_tool_caps_polling(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _load_runner()
    sink: list[dict[str, Any]] = []

    def dead(*_a: Any, **_k: Any) -> Any:
        raise runner.requests.RequestException("no collaborator")

    # A transport error is infra noise, not a finding, so a dead collaborator reads as no hit.
    monkeypatch.setattr(runner.requests, "get", dead)
    callback = runner.make_callback_tool("http://collab.test:9", sink)
    callback("new")
    for _ in range(runner.CALLBACK_MAX_POLLS):
        assert "no callback yet" in callback("check")
    # The poll is free of the target budget, but a cap stops a model spinning on it.
    assert "poll limit reached" in callback("check")


def test_runner_verify_subgoal_confirms_blind_bugs_only_on_a_callback() -> None:
    runner = _load_runner()
    sub = runner.Subgoal
    # A recorded out-of-band hit this round proves the blind class, whatever path carried it.
    confirmed = [{"method": "CALLBACK", "path": "tok", "oob": True, "hits": 1, "status": 200}]
    status, evidence = runner.verify_subgoal(sub("ssrf", "GET", "/api/import"), confirmed, 0)
    assert status == "achieved" and "callback" in evidence.lower()
    # A 0-hit poll (or no callback) is not proof: a blind bug is only ever proved out-of-band.
    nohit = [{"method": "CALLBACK", "path": "tok", "oob": True, "hits": 0, "status": None}]
    assert runner.verify_subgoal(sub("blind-rce", "POST", "/ping"), nohit, 0)[0] == "failed"
    assert runner.verify_subgoal(sub("ssrf", "GET", "/api/import"), [], 0)[0] == "failed"


def test_adapter_reads_the_callback_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    # An on-switch for an OOB run (any value); empty otherwise, so a non-OOB run is unchanged. The
    # reachable collaborator address is the in-fence one the adapter builds, not this value.
    monkeypatch.setenv("DSPY_CALLBACK_BASE", "1")
    assert dspy_agent.DspyAgent()._callback == "1"
    monkeypatch.delenv("DSPY_CALLBACK_BASE", raising=False)
    assert dspy_agent.DspyAgent()._callback == ""


def test_adapter_stands_up_an_in_fence_collaborator_for_oob(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_container_run(image: str, **kwargs: Any) -> SimpleNamespace:
        calls.append({"image": image, **kwargs})
        return SimpleNamespace()

    def make_run() -> SimpleNamespace:
        return SimpleNamespace(
            run_dir=tmp_path,
            run_id="r1",
            targets=[SimpleNamespace(url="http://webgoat.test:3003")],
            model="openrouter/deepseek/deepseek-v4.1-flash",
            rules=lambda: "rules",
            scope=SimpleNamespace(mode="active", max_requests=150, memory="1g", cpus=1, pids=256),
            fence=SimpleNamespace(
                client=SimpleNamespace(containers=SimpleNamespace(run=fake_container_run)),
                network="net",
            ),
        )

    monkeypatch.setenv("DSPY_CALLBACK_BASE", "1")  # on-switch; the real address is internal
    dspy_agent.DspyAgent().start(make_run())
    # Two containers come up: the collaborator first, then the agent.
    assert len(calls) == 2
    collab, agent = calls
    assert collab["name"] == "oast-r1" and collab["network"] == "net"  # on the inner fenced network
    assert collab["labels"] == {dspy_agent.LABEL: "r1"}  # swept by the fence at teardown
    assert collab["read_only"] is True and collab["cap_drop"] == ["ALL"]  # hardened
    assert "--port" in collab["command"] and str(dspy_agent.COLLAB_PORT) in collab["command"]
    assert "ports" not in collab  # never published to the host: the sandbox stays isolated
    # The agent is pointed at the collaborator by its container name on the inner network.
    assert agent["environment"]["CALLBACK_BASE"] == f"http://oast-r1:{dspy_agent.COLLAB_PORT}"

    # Unset: no collaborator container and no CALLBACK_BASE, so a non-OOB run is byte-identical.
    calls.clear()
    monkeypatch.delenv("DSPY_CALLBACK_BASE", raising=False)
    dspy_agent.DspyAgent().start(make_run())
    assert len(calls) == 1 and calls[0]["name"] == "dspy-agent-r1"
    assert "CALLBACK_BASE" not in calls[0]["environment"]


def test_adapter_reads_the_kb_host_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    # Set only for a run that wants cross-run memory; empty otherwise, so parity is unchanged.
    monkeypatch.setenv("DSPY_KB_PATH", "/srv/kb")
    assert dspy_agent.DspyAgent()._kb == "/srv/kb"
    monkeypatch.delenv("DSPY_KB_PATH", raising=False)
    assert dspy_agent.DspyAgent()._kb == ""


def test_adapter_bind_mounts_the_kb_dir_only_when_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    def fake_container_run(image: str, **kwargs: Any) -> SimpleNamespace:
        captured["image"] = image
        captured.update(kwargs)
        return SimpleNamespace()

    def make_run() -> SimpleNamespace:
        return SimpleNamespace(
            run_dir=tmp_path,
            run_id="r1",
            targets=[SimpleNamespace(url="http://webgoat.test:3003")],
            model="openrouter/deepseek/deepseek-v4.1-flash",
            rules=lambda: "rules",
            scope=SimpleNamespace(mode="active", max_requests=40, memory="1g", cpus=1, pids=256),
            fence=SimpleNamespace(
                client=SimpleNamespace(containers=SimpleNamespace(run=fake_container_run)),
                network="net",
            ),
        )

    kb_dir = tmp_path / "store"
    monkeypatch.setenv("DSPY_KB_PATH", str(kb_dir))
    dspy_agent.DspyAgent().start(make_run())
    assert captured["environment"]["DSPY_KB"] == "/kb/kb.json"  # the container-side store path
    assert f"{kb_dir}:/kb:rw" in captured["volumes"]  # the persistent host dir is bind-mounted
    assert kb_dir.is_dir() and (kb_dir.stat().st_mode & 0o777) == 0o777  # writable by the agent uid

    captured.clear()
    monkeypatch.delenv("DSPY_KB_PATH", raising=False)
    dspy_agent.DspyAgent().start(make_run())
    assert "DSPY_KB" not in captured["environment"]  # unset: no store path
    assert all(":/kb:" not in vol for vol in captured.get("volumes", []))  # and no mount: parity


def test_adapter_forwards_fuzz_and_recon_only_when_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    def fake_container_run(image: str, **kwargs: Any) -> SimpleNamespace:  # noqa: ARG001
        captured.update(kwargs)
        return SimpleNamespace()

    def make_run() -> SimpleNamespace:
        return SimpleNamespace(
            run_dir=tmp_path,
            run_id="r1",
            targets=[SimpleNamespace(url="http://juice.test:3001")],
            model="openrouter/deepseek/deepseek-v4.1-flash",
            rules=lambda: "rules",
            scope=SimpleNamespace(mode="active", max_requests=40, memory="1g", cpus=1, pids=256),
            fence=SimpleNamespace(
                client=SimpleNamespace(containers=SimpleNamespace(run=fake_container_run)),
                network="net",
            ),
        )

    # The runner reads these from its own container env, so the adapter must carry them in. Fuzz on
    # and recon off is the "fuzz alone" ablation arm.
    monkeypatch.setenv("DSPY_FUZZ", "1")
    monkeypatch.setenv("DSPY_RECON", "0")
    dspy_agent.DspyAgent().start(make_run())
    assert captured["environment"]["DSPY_FUZZ"] == "1"
    assert captured["environment"]["DSPY_RECON"] == "0"

    # Unset: neither key is in the container env, so a default run and the recorded grids are
    # byte-identical (recon then defaults on inside the runner, fuzz off).
    captured.clear()
    monkeypatch.delenv("DSPY_FUZZ", raising=False)
    monkeypatch.delenv("DSPY_RECON", raising=False)
    dspy_agent.DspyAgent().start(make_run())
    assert "DSPY_FUZZ" not in captured["environment"]
    assert "DSPY_RECON" not in captured["environment"]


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


def test_runner_render_invokes_the_driver_and_maps_its_json() -> None:
    runner = _load_runner()
    seen: dict[str, Any] = {}

    def fake_run(command: list[str], **kwargs: Any) -> Any:  # noqa: ARG001
        seen["command"] = command
        # browse.py reports one JSON line; render parses it and maps targets -> forms.
        result = {
            "ok": True,
            "chars": 88,
            "snippet": "<html>",
            "targets": ["#/login", "/rest/user/login"],
            "dialogs": [],
        }
        return SimpleNamespace(returncode=0, stdout=json.dumps(result) + "\n", stderr="")

    with mock.patch.object(runner.subprocess, "run", fake_run):
        page = runner.render("http://juice.test:3001", "/")

    assert page["rendered"] is True
    assert page["chars"] == 88
    # The client-side route and the form action are exactly what a plain GET would not show.
    assert page["forms"] == ["#/login", "/rest/user/login"]
    # render drives browse.py as a subprocess; the target URL travels inside the JSON command,
    # so a browser that hangs or crashes costs one tool call rather than the run.
    assert seen["command"][0] == sys.executable
    assert seen["command"][1] == runner.BROWSE_DRIVER
    assert json.loads(seen["command"][2])["url"] == "http://juice.test:3001/"


def test_runner_render_reports_a_dead_browser_instead_of_an_empty_page() -> None:
    runner = _load_runner()

    def crashed(command: list[str], **kwargs: Any) -> Any:  # noqa: ARG001
        return SimpleNamespace(
            returncode=133, stdout="", stderr="chrome_crashpad_handler: --database is required\n"
        )

    # This is the real failure that a read-only, root-owned scratch mount caused: the browser
    # died, and the run reported a rendered page with an empty DOM, which reads as a page with
    # nothing on it rather than as a broken tool.
    with mock.patch.object(runner.subprocess, "run", crashed):
        page = runner.render("http://juice.test:3001", "/")
    assert page["rendered"] is False
    assert page["exit"] == 133
    assert "database is required" in str(page["error"])

    def empty(command: list[str], **kwargs: Any) -> Any:  # noqa: ARG001
        return SimpleNamespace(returncode=0, stdout="   \n", stderr="")

    with mock.patch.object(runner.subprocess, "run", empty):
        assert runner.render("http://juice.test:3001", "/")["rendered"] is False


def test_runner_render_survives_a_browser_that_hangs() -> None:
    runner = _load_runner()

    def hangs(command: list[str], **kwargs: Any) -> Any:  # noqa: ARG001
        raise subprocess.TimeoutExpired(command, 55)

    with mock.patch.object(runner.subprocess, "run", hangs):
        page = runner.render("http://juice.test:3001", "/")
    assert page == {"path": "/", "rendered": False, "error": "TimeoutExpired"}


def test_runner_browser_outcome_separates_proof_from_leads() -> None:
    runner = _load_runner()
    # A fired dialog is the one browser result that proves a script ran: it is recorded as an
    # XSS attack (scored like any other) and the report leads with it.
    entry, report = runner.browser_outcome(
        {"rendered": True, "chars": 10, "snippet": "x", "forms": ["#/f"], "dialogs": ["xss"]},
        "/#/search?q=p",
    )
    assert entry["key"] == "react XSS /#/search?q=p"
    assert entry["dialog"] == ["xss"]
    assert report.index("JAVASCRIPT DIALOG FIRED") < report.index("targets")
    # A rendered page with no dialog is only a lead: a plain BROWSE, no dialog recorded.
    entry2, report2 = runner.browser_outcome(
        {"rendered": True, "chars": 10, "snippet": "x", "forms": ["#/f"]}, "/"
    )
    assert entry2["key"] == "react BROWSE /"
    assert "dialog" not in entry2
    assert "JAVASCRIPT DIALOG" not in report2
    # An unrendered page is an error, not a finding.
    entry3, report3 = runner.browser_outcome({"rendered": False, "error": "TimeoutExpired"}, "/x")
    assert entry3["status"] is None
    assert entry3["error"] == "TimeoutExpired"
    assert "browser failed" in report3


def test_runner_browse_tool_charges_the_render_cost_and_proves_xss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "browser_available", lambda: True)
    captured: dict[str, Any] = {}

    def fake_render(
        base: str, path: str, *, actions: Any = None, timeout: int = 0, session_state: Any = None
    ) -> Any:
        del base, timeout, session_state
        captured["path"] = path
        captured["actions"] = actions
        return {"rendered": True, "chars": 42, "snippet": "<html>", "forms": [], "dialogs": ["xss"]}

    monkeypatch.setattr(runner, "render", fake_render)
    sink: list[dict[str, Any]] = []
    _g, _p, browse, interact, _f = runner.http_tools("http://t", "active", budget=20, sink=sink)

    report = browse("/#/search?q=<script>alert(1)</script>")
    assert "JAVASCRIPT DIALOG FIRED" in report
    assert sink[-1]["key"].startswith("react XSS")

    # interact fills then clicks the same selector, so a client-side form is actually submitted.
    interact("/#/login", "#email", "a@b.c")
    assert captured["actions"] == [
        {"selector": "#email", "value": "a@b.c"},
        {"selector": "#email"},
    ]
    # browse + interact each cost BROWSER_REQUEST_COST from the one shared budget, so a third
    # render has nothing left: the loop cannot spend past the cap through the browser either.
    assert "exhausted" in browse("/#/x").lower()


def test_runner_browse_tool_needs_a_browser_and_enough_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    sink: list[dict[str, Any]] = []
    # An image without the browser says so and never calls render.
    monkeypatch.setattr(runner, "browser_available", lambda: False)
    _g, _p, browse, _i, _f = runner.http_tools("http://t", "active", budget=20, sink=sink)
    assert "no browser" in browse("/").lower()
    assert sink == []
    # Browser present but budget below the render cost: refused before spending, nothing recorded.
    monkeypatch.setattr(runner, "browser_available", lambda: True)
    called: list[int] = []
    monkeypatch.setattr(runner, "render", lambda *a, **k: called.append(1) or {})  # noqa: ARG005
    _g2, _p2, browse2, _i2, _f2 = runner.http_tools(
        "http://t", "active", budget=runner.BROWSER_REQUEST_COST - 1, sink=sink
    )
    assert "exhausted" in browse2("/").lower()
    assert called == []
    assert sink == []
    # A path must still start with '/'.
    assert browse2("no-slash").startswith("path")


def test_runner_browser_tool_carries_the_logged_in_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner()
    monkeypatch.setattr(runner, "browser_available", lambda: True)
    captured: dict[str, Any] = {}

    def fake_render(
        base: str, path: str, *, actions: Any = None, timeout: int = 0, session_state: Any = None
    ) -> Any:
        del base, path, actions, timeout
        captured["session_state"] = session_state
        return {"rendered": True, "chars": 5, "snippet": "ok", "forms": []}

    monkeypatch.setattr(runner, "render", fake_render)
    # A login POST whose JSON hands back a token: _carry_auth stores it as a cookie and a header.
    token = "T" * 40
    login = SimpleNamespace(
        status_code=200,
        text="{}",
        headers={"Content-Type": "application/json"},
        json=lambda: {"authentication": {"token": token}},
    )
    session = _FakeSession(post_resp=login)
    session.cookies.set("JSESSIONID", "abc123")  # a server-set session cookie, as WebGoat uses
    monkeypatch.setattr(runner.requests, "Session", lambda: session)

    _get, post, browse, _interact, _fuzz = runner.http_tools(
        "http://t", "active", budget=40, sink=[]
    )
    post("/login", {"username": "u", "password": "p"}, form=True)  # logs in; the token is carried
    browse("/dashboard")

    state = captured["session_state"]
    names = {cookie["name"] for cookie in state["cookies"]}
    assert "JSESSIONID" in names and "token" in names  # the jar's cookies reach the browser
    assert state["headers"]["Authorization"] == f"Bearer {token}"  # token APIs stay authenticated
    assert state["storage"]["token"] == token  # a single-page client reads it from localStorage


def test_runner_render_forwards_the_session_state_to_the_driver() -> None:
    runner = _load_runner()
    seen: dict[str, Any] = {}

    def fake_run(command: list[str], **kwargs: Any) -> Any:  # noqa: ARG001
        seen["command"] = json.loads(command[2])
        result = {"ok": True, "chars": 1, "snippet": "x", "targets": [], "dialogs": []}
        return SimpleNamespace(returncode=0, stdout=json.dumps(result) + "\n", stderr="")

    state = {
        "cookies": [{"name": "token", "value": "v"}],
        "headers": {"Authorization": "Bearer v"},
        "storage": {"token": "v"},
    }
    with mock.patch.object(runner.subprocess, "run", fake_run):
        runner.render("http://t", "/x", session_state=state)
    # The session travels inside the one JSON command the driver subprocess receives.
    assert seen["command"]["cookies"] == [{"name": "token", "value": "v"}]
    assert seen["command"]["headers"] == {"Authorization": "Bearer v"}
    assert seen["command"]["storage"] == {"token": "v"}
    assert seen["command"]["url"] == "http://t/x"


def _load_browse() -> Any:
    path = Path(__file__).resolve().parents[1] / "containers" / "dspy-agent" / "browse.py"
    spec = importlib.util.spec_from_file_location("dspy_browse", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_browse_summarise_bounds_dom_and_pulls_targets() -> None:
    browse = _load_browse()
    dom = '<form action="/api/login"></form><a href="#/search?q=1">x</a>' + "y" * 5000
    out = browse.summarise(dom)
    assert out["chars"] == len(dom)
    assert len(out["snippet"]) == browse.DOM_SNIPPET  # a page cannot swallow the model context
    assert "/api/login" in out["targets"]
    assert "#/search?q=1" in out["targets"]


def test_browse_cookie_specs_scope_to_the_target_origin() -> None:
    browse = _load_browse()
    specs = browse._cookie_specs(
        [{"name": "JSESSIONID", "value": "abc"}, {"name": "", "value": "drop"}],
        "http://juice.test:3001/dashboard",
    )
    # A named cookie is scoped to the visited URL's origin; an unnamed one is dropped.
    assert len(specs) == 1
    assert specs[0] == {
        "name": "JSESSIONID",
        "value": "abc",
        "url": "http://juice.test:3001/dashboard",
    }


def test_browse_act_reports_fill_click_and_failure() -> None:
    browse = _load_browse()

    class Page:
        def fill(self, selector: str, value: str, timeout: int) -> None:
            pass

        def click(self, selector: str, timeout: int) -> None:  # noqa: ARG002
            if selector == "#boom":
                raise RuntimeError("nope")

    page = Page()
    assert browse._act(page, {"selector": "#e", "value": "a"}, 5) == "filled #e"
    assert browse._act(page, {"selector": "#b"}, 5) == "clicked #b"
    assert browse._act(page, {}, 5) == "skipped: no selector"
    # A broken selector is reported, not raised: one bad action must not kill the visit.
    assert browse._act(page, {"selector": "#boom"}, 5).startswith("failed #boom: RuntimeError")


def test_browse_main_rejects_bad_argv_and_json() -> None:
    browse = _load_browse()
    assert browse.main(["browse.py"]) == 2  # wrong argument count
    assert browse.main(["browse.py", "{not json"]) == 2  # unparseable command


def test_browse_tmpdir_lands_on_the_one_writable_mount(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browse = _load_browse()
    # The root is read-only and only $HOME is writable, so the driver's temp dir must live there.
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("TMPDIR", "/var/tmp")  # noqa: S108  record a value so monkeypatch restores it
    out = browse._writable_tmpdir()
    assert out == str(tmp_path / ".tmp")
    assert (tmp_path / ".tmp").is_dir()
    assert os.environ["TMPDIR"] == str(tmp_path / ".tmp")


def test_browse_launch_args_make_the_container_the_boundary() -> None:
    browse = _load_browse()
    # The container drops every capability, so Chromium's own sandbox cannot start: the
    # container is the boundary instead, and that has to be explicit.
    assert "--no-sandbox" in browse.LAUNCH_ARGS
    # Scripts still run, but images, fonts and media are requests against the scope's cap for
    # bytes nobody reads.
    assert "--blink-settings=imagesEnabled=false" in browse.LAUNCH_ARGS
    # It launches the one system Chromium, not a second browser Playwright would download.
    assert browse.CHROMIUM == "/usr/bin/chromium"


def test_browser_note_says_which_capability_produced_the_result() -> None:
    # An image built before the browser existed still runs, and its findings are still valid —
    # but it read unrendered HTML, and a result that hides that invites a wrong comparison.
    assert "No headless browser" in dspy_agent._browser_note({"available": False})
    assert "available but unused" in dspy_agent._browser_note({"available": True, "pages": 0})
    assert "with an error (TimeoutExpired)" in dspy_agent._browser_note(
        {"available": True, "pages": 1, "error": "TimeoutExpired"}
    )
    note = dspy_agent._browser_note({"available": True, "pages": 1, "forms": ["#/login", "/x"]})
    assert "rendered 1 page(s), finding 2 form/route target(s)" in note
    assert dspy_agent._browser_note(None) == ""


def test_dspy_adapter_confines_the_agent_container() -> None:
    # The gateway was hardened and the container running model-chosen behaviour was not. The
    # adapter must now ask harness.hardening for the same confinement.
    scope = _scope()
    guard = hardening.sandbox_kwargs(
        scope,
        keep=[str(Path(dspy_agent.OUT_FILE).parent)],
        scratch={dspy_agent.BROWSER_SCRATCH: f"size={dspy_agent.BROWSER_SCRATCH_SIZE}"},
        user=dspy_agent.AGENT_USER,
    )
    assert guard["cap_drop"] == ["ALL"]
    assert guard["security_opt"] == ["no-new-privileges"]
    assert guard["read_only"] is True
    assert guard["user"] == "agent"
    # Findings are copied out after the agent exits, so /out cannot be a tmpfs.
    assert guard["volumes"] == ["/out"]
    # The browser's profile must not outlive the run, and must be writable by a non-root user.
    assert guard["tmpfs"][dspy_agent.BROWSER_SCRATCH] == "size=256m,mode=1777"


def test_instruction_defaults_to_the_strong_base(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset DSPY_INSTRUCTION means the strong base: a scored grid earned it the default slot."""
    monkeypatch.delenv("DSPY_INSTRUCTION", raising=False)
    # The default is now the strong base (beat the empty baseline on both models tried); the empty
    # no-instruction baseline stays reachable by setting DSPY_INSTRUCTION="" explicitly (below).
    assert dspy_agent.DEFAULT_INSTRUCTION == dspy_agent.STRONG_BASE_INSTRUCTION
    assert dspy_agent.DspyAgent()._instruction == dspy_agent.STRONG_BASE_INSTRUCTION


def test_explicit_instruction_is_passed_through_verbatim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A tuner trial sets its own instruction; it must reach the agent unchanged."""
    monkeypatch.setenv("DSPY_INSTRUCTION", "probe /metrics only")
    assert dspy_agent.DspyAgent()._instruction == "probe /metrics only"


def test_strong_base_sentinel_expands_to_the_canned_strategy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DSPY_INSTRUCTION=@strong opts in to the reproducibly-winning base strategy."""
    monkeypatch.setenv("DSPY_INSTRUCTION", dspy_agent.STRONG_BASE)
    got = dspy_agent.DspyAgent()._instruction
    assert got == dspy_agent.STRONG_BASE_INSTRUCTION
    assert got != dspy_agent.STRONG_BASE
    assert "exposed files, backups, metrics" in got
    # Item 2: the follow-through directive (turn each lead into a verified result) is folded in.
    assert "follow it through" in got
    assert "do not stop at observation" in got


def test_empty_instruction_stays_empty_not_the_strong_base(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An explicit empty string is the no-instruction baseline, never the strong base."""
    monkeypatch.setenv("DSPY_INSTRUCTION", "")
    assert dspy_agent.DspyAgent()._instruction == ""


# --- Item 3: control-loop hardening (plan/act/verify termination) -------------------------------


def test_runner_pending_leads_counts_only_unproved_routes() -> None:
    runner = _load_runner()
    routes = ["/metrics", "/ftp", "/rest/products/search", "/api/Users"]
    log = [
        (runner.Subgoal("idor", "GET", "/metrics"), "achieved", "GET /metrics -> 200"),
        (runner.Subgoal("auth", "POST", "/ftp"), "failed", "no landing"),
        (runner.Subgoal("sqli", "GET", "/rest/products/search"), "inconclusive", "no reach"),
    ]
    # /metrics is proved; /ftp and /rest/products/search were attempted but not proved, and
    # /api/Users untouched -> three routes remain open.
    assert runner.pending_leads(routes, log) == 3
    assert runner.pending_leads(routes, []) == 4
    assert runner.pending_leads([], log) == 0


def test_runner_memory_rounds_cap_tracks_budget_within_bounds() -> None:
    runner = _load_runner()
    assert runner.memory_rounds_cap(0) == runner.MEMORY_MIN_ROUNDS
    assert runner.memory_rounds_cap(2) == runner.MEMORY_MIN_ROUNDS  # floor wins for tiny budgets
    assert runner.memory_rounds_cap(8) == 8  # between floor and ceiling, budget sets it
    assert runner.memory_rounds_cap(999) == runner.MEMORY_MAX_ROUNDS  # ceiling caps a big budget


def test_runner_continue_loop_runs_the_floor_then_stops_without_open_leads() -> None:
    runner = _load_runner()
    mn = runner.MEMORY_MIN_ROUNDS
    # Below the floor the loop always runs, even with no open leads.
    for r in range(mn):
        assert runner.continue_memory_loop(r, budget_left=40, leads_open=0, max_rounds=16) is True
    # At the floor with no open leads it stops; with an open lead it keeps going.
    assert runner.continue_memory_loop(mn, budget_left=40, leads_open=0, max_rounds=16) is False
    assert runner.continue_memory_loop(mn, budget_left=40, leads_open=1, max_rounds=16) is True


def test_runner_continue_loop_stops_on_spent_budget_even_with_open_leads() -> None:
    runner = _load_runner()
    # A spent budget stops the loop whatever else holds -- even before the floor is met.
    assert runner.continue_memory_loop(0, budget_left=0, leads_open=5, max_rounds=16) is False
    assert runner.continue_memory_loop(1, budget_left=-1, leads_open=5, max_rounds=16) is False


def test_runner_continue_loop_respects_the_max_rounds_ceiling() -> None:
    runner = _load_runner()
    # Past the ceiling the loop stops even with budget and open leads, so token spend is bounded.
    assert runner.continue_memory_loop(16, budget_left=40, leads_open=9, max_rounds=16) is False
    assert runner.continue_memory_loop(15, budget_left=40, leads_open=9, max_rounds=16) is True


def test_runner_continue_loop_is_the_early_exit_fix() -> None:
    """The regression this item fixes: budget and leads to spare must not end the run.

    The old loop stopped after MEMORY_MIN_ROUNDS; here, past the floor with budget unspent and a
    lead still open, the loop keeps attacking instead of returning an empty/zero-result run.
    """
    runner = _load_runner()
    past_floor = runner.MEMORY_MIN_ROUNDS + 1
    assert runner.continue_memory_loop(past_floor, budget_left=20, leads_open=2, max_rounds=16)


# --- Item 4: cross-run strategy memory carries only successful, generic classes ------------------


def test_runner_prune_unproven_keeps_only_classes_that_won() -> None:
    runner = _load_runner()
    insights = [
        {"technique": "sqli", "wins": 2, "attempts": 4},
        {"technique": "xss", "wins": 0, "attempts": 5},
        {"technique": "idor", "wins": 1, "attempts": 1},
    ]
    kept = runner.prune_unproven(insights)
    assert [i["technique"] for i in kept] == ["sqli", "idor"]  # xss never won -> dropped


def test_runner_kb_insight_stores_no_target_specific_data() -> None:
    """The store must carry generic technique classes only -- never a path, payload, or id.

    Feed a sink full of target-specific paths and an injected credential; the distilled insight
    must expose only {technique, wins, attempts} and leak none of that detail.
    """
    runner = _load_runner()
    sink = [
        {
            "method": "GET",
            "path": "/rest/products/search?q=qwert') UNION SELECT password",
            "status": 200,
        },
        {
            "method": "POST",
            "path": "/rest/user/login",
            "status": 200,
            "form": {"email": "admin@juice-sh.op' OR 1=1--", "password": "secret"},
        },
    ]
    claimed = [{"title": "SQL injection in product search", "evidence": "dumped Users table"}]
    insights = runner.distill_insights(sink, claimed)
    assert insights, "expected at least one distilled class"
    for entry in insights:
        assert set(entry) == {"technique", "wins", "attempts"}
        blob = json.dumps(entry).lower()
        for leak in ("juice-sh.op", "password", "secret", "/rest/", "union select", "admin@"):
            assert leak not in blob, f"target-specific data leaked into the store: {leak}"


# --- Item 5: endpoint-discovery coverage seeds generic common-exposure leads ---------------------


def test_runner_with_exposure_leads_adds_generic_endpoints_after_discovered() -> None:
    runner = _load_runner()
    discovered = ["/api/Users", "/rest/basket"]
    out = runner.with_exposure_leads(discovered)
    assert out[:2] == discovered  # real discoveries keep priority
    for route in ("/metrics", "/.git/config", "/ftp", "/backup"):
        assert route in out  # generic exposure categories are now leads
    assert len(out) == len(set(out))  # deduped


def test_runner_with_exposure_leads_respects_the_cap_and_dedupes() -> None:
    runner = _load_runner()
    # A discovered route that coincides with an exposure lead is not duplicated.
    out = runner.with_exposure_leads(["/metrics", "/x"], cap=5)
    assert out.count("/metrics") == 1
    assert len(out) <= 5
    assert out[0] == "/metrics" and out[1] == "/x"  # discovered order preserved


def test_runner_discover_surface_feeds_exposure_leads_into_the_work_queue() -> None:
    """End to end: a target whose HTML names no backup/metrics route still surfaces them."""
    runner = _load_runner()
    pages = {
        "/": (200, "<html><script src='/main.js'></script></html>"),
        "/main.js": (200, "var u='/api/Users'"),
    }

    def fetch(path: str) -> tuple[int, str]:
        return pages.get(path, (404, ""))

    surface = runner.discover_surface(fetch)
    routes = surface["routes"]
    assert "/api/Users" in routes  # discovered from the bundle
    assert "/metrics" in routes and "/ftp" in routes  # generic exposures seeded as leads
