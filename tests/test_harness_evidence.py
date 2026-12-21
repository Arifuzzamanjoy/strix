import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from pypdf import PdfReader

import harness.__main__ as runner
from harness import compare, evidence, passive


RUN = {"framework": "strix", "model": "openrouter/x/y", "run_id": "r1"}


def gateway_log() -> list[dict]:
    base = {"time": 1797799200.0, "kind": "target", "host": "juice.lab", "port": 80}
    return [
        {
            **base,
            "event": "forwarded",
            "method": "GET",
            "path": "/rest/products/search?q=1",
            "status": 200,
            "bytes": 512,
        },
        {
            **base,
            "event": "blocked",
            "method": "POST",
            "path": "/api/Users",
            "status": 403,
            "bytes": 0,
            "reason": "method not allowed in non-invasive mode",
        },
        {
            **base,
            "kind": "llm",
            "event": "forwarded",
            "method": "POST",
            "path": "/x",
            "status": 200,
            "bytes": 1,
        },
        {"time": 1797799200.0, "event": "ready"},
    ]


FINDING = {
    "id": "vuln-1",
    "title": "SQL injection in product search",
    "severity": "HIGH",
    "timestamp": "2026-12-20 20:45:00 UTC",
    "endpoint": "/rest/products/search",
    "method": "GET",
    "cwe": "CWE-89",
    "poc_script_code": "curl 'http://juice.lab/rest/products/search?q=%27'",
    "evidence": 'SQLITE_ERROR: near "\'"',
}


def test_gateway_entries_become_observed_records() -> None:
    records = evidence.from_gateway(gateway_log(), RUN)
    assert [r.title for r in records] == [
        "forwarded: GET /rest/products/search?q=1",
        "blocked: POST /api/Users",
    ]
    assert all(r.kind == "observed" and r.source == "gateway" for r in records)
    assert records[0].endpoint == "/rest/products/search"
    assert records[0].timestamp == "2026-12-20T20:40:00+00:00"
    assert records[1].raw_output == "method not allowed in non-invasive mode"


def test_strix_findings_become_interpretations() -> None:
    (record,) = evidence.from_strix([FINDING], RUN)
    assert record.kind == "interpretation"
    assert record.severity == "high"
    assert record.command.startswith("curl")
    assert record.refs["cwe"] == "CWE-89"
    assert record.timestamp == "2026-12-20T20:45:00+00:00"
    assert record.model == "openrouter/x/y"


def test_records_round_trip_and_ids_are_stable(tmp_path: Path) -> None:
    records = evidence.from_strix([FINDING], RUN) + evidence.from_gateway(gateway_log(), RUN)
    evidence.write(tmp_path / "e.jsonl", records)
    assert evidence.read(tmp_path / "e.jsonl") == records
    assert evidence.from_strix([FINDING], RUN)[0].id == records[0].id


def test_raw_output_is_capped() -> None:
    record = evidence.Evidence("gateway", "observed", "t", "c", "x" * 10_000, "now")
    assert len(record.raw_output) == evidence.RAW_LIMIT


def make_run(
    folder: Path,
    run_id: str,
    model: str,
    findings: list,
    ended: str = "finished",
    forwarded: int = 1,
) -> Path:
    folder.mkdir()
    result = {
        "run_id": run_id,
        "framework": "strix",
        "model": model,
        "ended": ended,
        "started": "2026-12-20T20:40:00+00:00",
        "minutes": 5.0,
        "cost_usd": 0.01,
        "requests": {"forwarded": forwarded, "blocked": 1, "failed": 0},
        "summary": {"executive_summary": "Looked at search."},
        "findings": findings,
    }
    (folder / "result.json").write_text(json.dumps(result))
    lines = gateway_log() if forwarded else []
    (folder / "requests.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    return folder


def test_comparison_groups_findings_and_flags_partial_runs(tmp_path: Path) -> None:
    similar = {**FINDING, "title": "SQL injection in the product search", "severity": "critical"}
    first = make_run(tmp_path / "a", "a", "openrouter/z-ai/glm-5.3", [FINDING])
    second = make_run(
        tmp_path / "b", "b", "openrouter/deepseek/flash", [similar], ended="run hour cap reached"
    )
    third = make_run(tmp_path / "c", "c", "openrouter/other", [], forwarded=0)
    runs = [compare.load_run(path) for path in (first, second, third)]
    view = compare.build(runs, None)

    assert view["partial"] is True
    assert [r["coverage"] for r in view["runs"]] == ["complete", "partial", "partial"]
    (row,) = view["findings"]
    assert row["cells"] == {
        "a": "high (request seen)",
        "b": "critical (request seen)",
        "c": "not reported",
    }
    assert view["observed_paths"]["GET /rest/products/search"] == {"a": "200", "b": "200"}

    paths = compare.write(view, tmp_path / "out")
    text = paths[1].read_text()
    assert "Partial coverage" in text and "(interpretation)" in text and "(observed)" in text
    pdf_text = "".join(page.extract_text() for page in PdfReader(paths[2]).pages)
    assert "Side-by-side comparison" in pdf_text and "SQL injection" in pdf_text


CRT = [
    {"name_value": "example.org\n*.example.org"},
    {"name_value": "api.example.org"},
    {"name_value": "evil.com\nwww.example.org.attacker.net"},
]


DNS = {
    ("api.example.org", "A"): [{"type": 1, "data": "93.184.215.14"}],
    ("example.org", "A"): [{"type": 1, "data": "10.0.0.5"}],
    ("example.org", "TXT"): [{"type": 16, "data": '"v=spf1 -all"'}],
}
LOOKUPS = {
    "crt.sh": lambda _q: CRT,
    "cloudflare-dns.com": lambda q: {"Answer": DNS.get((q["name"][0], q["type"][0]), [])},
    "/data/network-info/data.json": lambda _q: {
        "data": {"asns": ["15133"], "prefix": "93.184.215.0/24"}
    },
    "/data/as-overview/data.json": lambda _q: {"data": {"holder": "EDGECAST"}},
}


def fake_fetch(asked: list[str]):
    def fetch(url: str):
        asked.append(url)
        parts = urlsplit(url)
        if parts.hostname == "rdap.org":
            raise OSError("rdap down")
        for key, answer in LOOKUPS.items():
            if key in (parts.hostname, parts.path):
                return answer(parse_qs(parts.query))
        raise AssertionError(f"unexpected lookup {url}")

    return fetch


def test_discovery_only_asks_lookup_services() -> None:
    asked: list[str] = []
    found = passive.Discovery("Example.org.", fetch=fake_fetch(asked))
    result = found.run()

    hosts = [a["host"] for a in result["assets"]]
    assert hosts == ["api.example.org", "example.org"]

    assert {urlsplit(u).hostname for u in asked} <= set(passive.LOOKUP_HOSTS)
    # The private address gets no network lookup; the public one does.
    assert result["networks"] == [
        {
            "ip": "93.184.215.14",
            "asns": ["15133"],
            "prefix": "93.184.215.0/24",
            "holder": "EDGECAST",
        }
    ]
    assert result["registration"] == {}
    assert result["errors"] and "rdap down" in result["errors"][0]
    assert next(a for a in result["assets"] if a["host"] == "example.org")["dns"]["TXT"] == [
        "v=spf1 -all"
    ]
    assert all(e.kind == "observed" for e in found.evidence)

    sheet = passive.signoff_sheet(result)
    assert "| [ ] | api.example.org | 93.184.215.14 | AS15133 EDGECAST |" in sheet
    assert "may be incomplete" in sheet


@pytest.mark.parametrize("bad", ["", "localhost", "-a.com", "a..com", "http://x.com"])
def test_discovery_refuses_non_domains(bad: str) -> None:
    with pytest.raises(ValueError, match="not a domain"):
        passive.Discovery(bad, fetch=lambda _url: None)


def test_lookup_refuses_other_hosts() -> None:
    with pytest.raises(ValueError, match="not a lookup service"):
        passive.http_json("https://target.example.org/")


def test_key_credit_reads_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    class Reply:
        def __init__(self, data: dict) -> None:
            self.data = data

        def raise_for_status(self) -> None: ...

        def json(self) -> dict:
            return {"data": self.data}

    monkeypatch.setattr(runner.requests, "get", lambda *_a, **_k: Reply({"limit_remaining": 0}))
    assert runner.key_credit("k") == 0.0
    monkeypatch.setattr(runner.requests, "get", lambda *_a, **_k: Reply({"limit_remaining": None}))
    assert runner.key_credit("k") is None
    monkeypatch.setattr(runner.requests, "get", lambda *_a, **_k: Reply({"usage": 1.25}))
    assert runner.key_spent("k") == 1.25

    def offline(*_a: object, **_k: object) -> Reply:
        raise runner.requests.ConnectionError

    monkeypatch.setattr(runner.requests, "get", offline)
    assert runner.key_spent("k") is None


def test_budget_stop_marks_a_run_partial(tmp_path: Path) -> None:
    folder = make_run(tmp_path / "a", "a", "openrouter/z-ai/glm-5.3", [])
    strix_dir = folder / "strix_runs" / "x"
    strix_dir.mkdir(parents=True)
    (strix_dir / "run.json").write_text("{}")
    (strix_dir / "strix.log").write_text(
        "agent 1 reached the scan budget limit; stopping the scan\n"
    )
    run = compare.load_run(folder)
    assert run["ended"] == "budget cap reached"
    assert run["coverage"] == "partial"


def test_blocked_and_failed_requests_are_recorded() -> None:
    run = {"framework": "strix", "model": "m", "run_id": "r"}
    entry = {"kind": "target", "method": "GET", "host": "a.test", "port": 80, "path": "/"}
    log = [{**entry, "event": name, "reason": f"{name} here"} for name in ("blocked", "failed")]
    records = evidence.from_gateway(log, run)
    assert [record.raw_output for record in records] == ["blocked here", "failed here"]
