import itertools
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


def dspy_run(folder: Path, run_id: str, findings: list, framework: str = "dspy") -> Path:
    """A finished run of a framework that is not Strix."""
    folder.mkdir()
    result = {
        "run_id": run_id,
        "framework": framework,
        "model": "openrouter/deepseek/flash",
        "ended": "finished",
        "started": "2026-12-20T20:40:00+00:00",
        "minutes": 2.0,
        "cost_usd": 0.01,
        "requests": {"forwarded": 1, "blocked": 1, "failed": 0},
        "summary": {"technical_analysis": "Prose about the run as a whole."},
        "findings": findings,
    }
    (folder / "result.json").write_text(json.dumps(result))
    (folder / "requests.jsonl").write_text("".join(json.dumps(x) + "\n" for x in gateway_log()))
    return folder


def test_non_strix_findings_keep_their_severity_and_account() -> None:
    """A DSPy finding rates itself; that rating used to be thrown away.

    for_run built these records with no severity and dumped the whole item into raw_output, so
    the comparison dropped every one of them and the DSPy column always read "not reported".
    """
    item = {
        "title": "SQL Injection in /rest/products/search",
        "severity": "critical",
        "evidence": "GET /rest/products/search?q=test' returned HTTP 500.",
    }
    (record,) = evidence.from_items([item], RUN)
    assert record.severity == "critical"
    assert record.raw_output.startswith("GET /rest/products/search")
    assert record.kind == "interpretation"


def test_findings_without_a_severity_still_reach_the_table(tmp_path: Path) -> None:
    """Cairn rates nothing, so its findings carry no severity -- they must not vanish.

    group_findings skipped every record with no severity, which took the unrated findings of
    whole frameworks with it. They now appear as "not rated"; only a run that did not report a
    finding reads "not reported".
    """
    unrated = dspy_run(tmp_path / "u", "u", [{"title": "Directory listing on /ftp"}], "cairn")
    runs = [compare.load_run(unrated)]
    view = compare.build(runs, None)
    titles = [row["title"] for row in view["findings"]]
    assert "Directory listing on /ftp" in titles
    row = next(r for r in view["findings"] if r["title"] == "Directory listing on /ftp")
    assert row["cells"]["u"].startswith("not rated")
    # the narrative section is prose about the run, not a finding
    assert "technical analysis" not in titles


def test_report_shows_the_evidence_and_the_requests_behind_a_finding(tmp_path: Path) -> None:
    """The report used to show only a severity and "request seen"."""
    item = {
        "title": "SQL injection in search",
        "severity": "critical",
        "evidence": "GET /rest/products/search?q=1 returned HTTP 500 with a SQLITE_ERROR.",
        "poc": "curl 'http://t/rest/products/search?q=1'",
    }
    runs = [compare.load_run(dspy_run(tmp_path / "d", "d", [item]))]
    view = compare.build(runs, None)
    (row,) = [r for r in view["findings"] if r["title"] == "SQL injection in search"]
    (detail,) = row["evidence"]["d"]
    assert detail["severity"] == "critical"
    assert "SQLITE_ERROR" in detail["account"]
    assert detail["command"].startswith("curl")
    assert any("/rest/products/search" in r for r in detail["requests"])

    text = compare.markdown(view)
    assert "Evidence behind each finding" in text
    assert "SQLITE_ERROR" in text
    assert "Requests seen (observed)" in text


def test_evidence_text_cannot_break_the_markdown_table() -> None:
    """Evidence comes from the target and the model, so it may hold a pipe or a newline."""
    assert compare._cell("a | b") == "a \\| b"
    assert compare._cell("two\nlines") == "two lines"


def test_evidence_in_the_pdf_survives_markup_characters(tmp_path: Path) -> None:
    """A '<' in model or target text must not be read as the PDF library's own markup."""
    item = {
        "title": "Reflected <script> in search",
        "severity": "high",
        "evidence": "payload <script>alert(1)</script> & a stray ampersand came back",
    }
    runs = [compare.load_run(dspy_run(tmp_path / "x", "x", [item]))]
    paths = compare.write(compare.build(runs, None), tmp_path / "out")
    pdf_text = "".join(page.extract_text() for page in PdfReader(paths[2]).pages)
    assert "Evidence behind each finding" in pdf_text
    assert "script" in pdf_text and "&amp;" not in pdf_text


@pytest.mark.parametrize(
    ("account", "path", "expected"),
    [
        ("Enumerated /api/Products0 and /api/Products1 freely.", "/api", False),
        ("Enumerated /api/Products0 freely.", "/api/Products0", True),
        ("GET /rest/products/search?q=1 returned 500", "/rest/products/search", True),
        ("the listing at /ftp/ is open", "/ftp", True),
        ("the listing at /ftp.", "/ftp", True),
        ("fetched /package.json", "/package", False),
        ("fetched /package.json", "/package.json", True),
        ("hit /api, then stopped", "/api", True),
        # nothing to the left of the match was checked, so /rest/api counted as /api
        ("Weak thing at /rest/api", "/api", False),
        ("Weak thing at /rest/api and at /api", "/api", True),
        ("curl http://host:3000/api", "/api", True),
        ("curl http://host:3000/rest/api", "/api", False),
        ("GET /api?limit=1 returned 200", "/api", True),
        # a run of path characters stops at ":", so only an address with a port worked
        ("https://example.com/api returned 200", "/api", True),
        ("http://host/api returned 200", "/api", True),
        ("http://host/rest/api returned 200", "/api", False),
        ("https://example.com/api/Products0", "/api", False),
        ("https://example.com/api", "/example.com/api", False),
    ],
)
def test_only_whole_paths_count_as_evidence(account: str, path: str, expected: bool) -> None:
    """A substring test put a logged GET /api under a finding about /api/Products0.

    That is evidence for a different request, printed in a client's report as if it supported
    the claim.
    """
    assert compare.mentions_path(account, path) is expected


def test_the_same_issue_from_two_frameworks_shares_one_row(tmp_path: Path) -> None:
    """Strix and DSPy name the same SQL injection differently, and used to get a row each."""
    strix = make_run(
        tmp_path / "s",
        "s",
        "openrouter/a",
        [
            {
                **FINDING,
                "title": "SQL injection in product search",
                "endpoint": "/rest/products/search",
            }
        ],
    )
    dspy = dspy_run(
        tmp_path / "d",
        "d",
        [
            {
                "title": "SQL Injection in /rest/products/search (q parameter)",
                "severity": "critical",
                "evidence": "GET /rest/products/search?q=test' returned HTTP 500.",
            }
        ],
    )
    view = compare.build([compare.load_run(strix), compare.load_run(dspy)], None)
    (row,) = view["findings"]
    assert row["cells"]["s"].startswith("high")
    assert row["cells"]["d"].startswith("critical")


@pytest.mark.parametrize(
    ("title", "severity"),
    [
        ("Cross-site scripting in /rest/products/search", "high"),  # other class, same path
        ("SQL Injection in /rest/user/login", "high"),  # same class, other path
    ],
)
def test_different_issues_are_never_merged(tmp_path: Path, title: str, severity: str) -> None:
    """A wrong merge in a client's report is worse than a missed one."""
    strix = make_run(
        tmp_path / "s",
        "s",
        "openrouter/a",
        [
            {
                **FINDING,
                "title": "SQL injection in product search",
                "endpoint": "/rest/products/search",
            }
        ],
    )
    other = dspy_run(tmp_path / "d", "d", [{"title": title, "severity": severity}])
    view = compare.build([compare.load_run(strix), compare.load_run(other)], None)
    assert len(view["findings"]) == 2


def test_an_unclassifiable_finding_stays_on_its_own_row(tmp_path: Path) -> None:
    """Nothing this cannot classify is merged on a guess."""
    a = dspy_run(tmp_path / "a", "a", [{"title": "Odd behaviour on /x", "severity": "low"}])
    b = dspy_run(tmp_path / "b", "b", [{"title": "Strange response on /x", "severity": "low"}])
    view = compare.build([compare.load_run(a), compare.load_run(b)], None)
    assert len(view["findings"]) == 2


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Exposed source map on /x", ""),  # "rce" read inside "source"
        ("No brute force protection on /x", ""),  # and inside "force"
        ("Unlimited resource use on /x", ""),  # and inside "resource"
        ("Remote code execution in the upload handler", "command injection"),
        ("SQLi-based dump of the users table", "sql injection"),
        ("NoSQL injection on /x", "nosql injection"),
        ("SQL injection on /x", "sql injection"),
    ],
)
def test_a_class_keyword_is_a_word_not_a_run_of_letters(title: str, expected: str) -> None:
    """ "rce" was found inside "source", "force" and "resource"."""
    assert compare.issue_class(title) == expected


def test_findings_that_only_share_letters_are_not_merged(tmp_path: Path) -> None:
    """Two unrelated findings on one page were reported as one command injection."""
    a = dspy_run(tmp_path / "a", "a", [{"title": "Exposed source map on /x", "severity": "low"}])
    b = dspy_run(
        tmp_path / "b", "b", [{"title": "No brute force protection on /x", "severity": "medium"}]
    )
    view = compare.build([compare.load_run(a), compare.load_run(b)], None)
    assert len(view["findings"]) == 2


def test_nosql_injection_is_not_sql_injection(tmp_path: Path) -> None:
    """A NoSQL injection carries a different fix, so it is a finding of its own."""
    a = dspy_run(
        tmp_path / "a",
        "a",
        [{"title": "NoSQL injection in the search filter of /x", "severity": "high"}],
    )
    b = dspy_run(
        tmp_path / "b",
        "b",
        [{"title": "SQL injection in the q parameter of /x", "severity": "high"}],
    )
    view = compare.build([compare.load_run(a), compare.load_run(b)], None)
    assert len(view["findings"]) == 2


def test_a_run_reporting_two_of_one_issue_keeps_both(tmp_path: Path) -> None:
    """The second was dropped: one finding per run per row was all the row could hold."""
    run_dir = dspy_run(
        tmp_path / "d",
        "d",
        [
            {"title": "SQL injection in the q parameter of /x", "severity": "critical"},
            {"title": "Blind SQLi through the sort field of /x", "severity": "high"},
        ],
    )
    view = compare.build([compare.load_run(run_dir)], None)
    (row,) = view["findings"]
    assert [detail["severity"] for detail in row["evidence"]["d"]] == ["critical", "high"]
    assert row["cells"]["d"] == "critical (no matching request); high (no matching request)"
    text = compare.markdown(view)
    assert "Blind SQLi through the sort field of /x" in text


def test_every_finding_reported_reaches_the_report_exactly_once(tmp_path: Path) -> None:
    """Findings in against findings out, over several runs with mixed classes and paths."""
    first = [
        {"title": "SQL injection in the q parameter of /rest/products/search", "severity": "high"},
        {"title": "Blind SQLi through the sort field of /rest/products/search", "severity": "low"},
        {"title": "Cross-site scripting in /rest/products/search", "severity": "medium"},
        {"title": "Exposed source map on /assets/main.js.map", "severity": "low"},
    ]
    second = [
        {"title": "SQL Injection in /rest/products/search", "severity": "critical"},
        {"title": "NoSQL injection in the filter of /rest/products/search", "severity": "high"},
        {"title": "No brute force protection on /rest/user/login", "severity": "medium"},
    ]
    runs = [
        compare.load_run(dspy_run(tmp_path / "a", "a", first)),
        compare.load_run(dspy_run(tmp_path / "b", "b", second, "cairn")),
    ]
    view = compare.build(runs, None)
    reported = [
        detail
        for row in view["findings"]
        for details in row["evidence"].values()
        for detail in details
    ]
    assert len(reported) == len(first) + len(second)
    assert sorted(d["title"] for d in reported) == sorted(item["title"] for item in first + second)
    # Every finding is named in the report, and no finding is named under two rows.
    text = compare.markdown(view)
    assert all(item["title"] in text for item in first + second)
    rows_naming = {
        detail["title"]: row["title"]
        for row in view["findings"]
        for details in row["evidence"].values()
        for detail in details
    }
    assert len(rows_naming) == len(reported)
    # The three SQL injections on the search path share one row; the other classes do not.
    sql = next(r for r in view["findings"] if r["title"].startswith("SQL injection in the q"))
    assert len(sql["evidence"]["a"]) == 2
    assert len(sql["evidence"]["b"]) == 1
    assert len(view["findings"]) == 5


@pytest.mark.parametrize(
    "endpoint",
    [
        "/rest/products/search",
        "https://juice.lab/rest/products/search",
        "http://juice.lab:3000/rest/products/search",
        "/rest/products/search/",
        "GET /rest/products/search",
        "/rest/products/search?q=1",
    ],
)
def test_an_endpoint_is_matched_however_it_is_written(tmp_path: Path, endpoint: str) -> None:
    """The endpoint field was compared to the gateway's log as a literal string.

    Only a bare path with no query and no trailing slash ever matched, so a finding was
    reported with no matching request though the request was in the log.
    """
    item = {"title": "Weak thing", "severity": "low", "endpoint": endpoint}
    run_dir = dspy_run(tmp_path / "e", "e", [item])
    view = compare.build([compare.load_run(run_dir)], None)
    assert view["findings"][0]["cells"]["e"] == "low (request seen)"


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("SQL injection in /rest/products", "SQL injection in /rest/users"),
        (
            "SQL injection in login endpoint /rest/user/login",
            "SQL injection in search endpoint /rest/user/search",
        ),
    ],
)
def test_findings_on_different_pages_are_never_merged(
    tmp_path: Path, first: str, second: str
) -> None:
    """Near-identical wording put two pages on one row, under one of the two names."""
    a = dspy_run(tmp_path / "a", "a", [{"title": first, "severity": "high"}])
    b = dspy_run(tmp_path / "b", "b", [{"title": second, "severity": "high"}])
    view = compare.build([compare.load_run(a), compare.load_run(b)], None)
    assert len(view["findings"]) == 2


@pytest.mark.parametrize("order", list(itertools.permutations("abc")))
def test_a_third_finding_cannot_bridge_two_pages(tmp_path: Path, order: tuple[str, ...]) -> None:
    """A finding naming both pages used to join them, whatever order the runs came in."""
    titles = {
        "a": "SQL injection in /rest/products",
        "b": "SQL injection in /rest/products and /rest/users",
        "c": "SQL injection in /rest/users",
    }
    runs = [
        compare.load_run(
            dspy_run(tmp_path / key, key, [{"title": titles[key], "severity": "high"}])
        )
        for key in order
    ]
    view = compare.build(runs, None)
    assert len(view["findings"]) == 2


def test_a_very_long_finding_title_does_not_break_the_pdf(tmp_path: Path) -> None:
    """Cairn turns each fact description into a title and can write a very long one.

    The full title went into a PDF table cell, and reportlab gave up on the whole page
    ("too large on page"), taking the comparison down with it. The tables clip; the JSON keeps
    the title in full.
    """
    title = ("; ".join(f"fact {i}: the host exposes something notable" for i in range(200)))[:8000]
    run_dir = dspy_run(tmp_path / "c", "c", [{"title": title, "id": "f1"}], "cairn")
    view = compare.build([compare.load_run(run_dir)], None)
    paths = compare.write(view, tmp_path / "out")

    assert json.loads(paths[0].read_text())["findings"][0]["title"] == title
    assert len(PdfReader(paths[2]).pages) >= 1
    assert "..." in paths[1].read_text()


def test_a_framework_that_gives_no_account_shows_no_raw_json(tmp_path: Path) -> None:
    """Cairn carries only a title and an id; the whole item used to be printed as the account."""
    run_dir = dspy_run(
        tmp_path / "c", "c", [{"title": "Directory listing on /ftp", "id": "fact-3"}], "cairn"
    )
    view = compare.build([compare.load_run(run_dir)], None)
    (detail,) = view["findings"][0]["evidence"]["c"]
    assert detail["account"] == ""
    assert "fact-3" not in compare.markdown(view)
    assert '{"title"' not in compare.markdown(view)
