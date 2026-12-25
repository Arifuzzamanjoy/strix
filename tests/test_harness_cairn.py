"""Cairn adapter helpers: finding the worker's output paths and its write-up."""

from __future__ import annotations

from typing import TYPE_CHECKING

from harness.frameworks import cairn


if TYPE_CHECKING:
    from pathlib import Path


def test_manifest_is_external_agpl_peer() -> None:
    assert cairn.Cairn.manifest.name == "cairn"
    assert cairn.Cairn.manifest.external is True  # AGPL source, never vendored here
    assert cairn.Cairn.manifest.license == "AGPL-3.0"
    assert cairn.Cairn.needs_llm_route is True  # its worker calls the model via the gateway


def test_count_leads_follows_enumeration_not_fact_count() -> None:
    # Cairn records one summary fact that enumerates its findings as "(1) ... (N)";
    # the count follows the enumeration, not the number of facts. origin/goal are excluded
    # by the caller, so count_leads only sees real findings.
    facts = [
        {
            "id": "f001",
            "description": (
                "Confirmed weaknesses: (1) SQL injection; (2) directory listing; "
                "(3) OAuth clientId leak (1005-abc not a count); (4) weak MD5."
            ),
        }
    ]
    assert cairn.count_leads(facts) == 4
    # A fact with no enumeration markers counts as a single finding.
    assert cairn.count_leads([{"id": "f001", "description": "exposed admin panel"}]) == 1
    assert cairn.count_leads([]) == 0


class _FakeDispatcher:
    """Stands in for the dispatcher subprocess: poll() returns its exit code, or None if up."""

    def __init__(self, code: int | None) -> None:
        self._code = code

    def poll(self) -> int | None:
        return self._code


def _cairn_poll(status: str, dispatcher: _FakeDispatcher | None) -> int | None:
    agent = cairn.Cairn()
    agent._dispatcher = dispatcher
    agent._project = {"project": {"id": "p1", "status": status}, "facts": []}
    agent._refresh = lambda: None  # type: ignore[method-assign]  # don't hit the network
    return agent.poll()


def test_poll_running_project_reports_done_only_when_completed() -> None:
    # Dispatcher still up (poll None): not done until the project reports completed.
    assert _cairn_poll("running", _FakeDispatcher(None)) is None
    assert _cairn_poll("completed", _FakeDispatcher(None)) == 0


def test_poll_clean_dispatcher_exit_after_completion_is_success() -> None:
    # The regression: a dispatcher that exits 0 as the project completes must read as success,
    # not be turned into an error by "code or 1".
    assert _cairn_poll("completed", _FakeDispatcher(0)) == 0


def test_poll_dispatcher_death_before_completion_is_an_error() -> None:
    # Exiting before the project completes is a real failure, and a bare exit keeps rc 1.
    assert _cairn_poll("running", _FakeDispatcher(0)) == 1
    assert _cairn_poll("running", _FakeDispatcher(2)) == 2


def test_poll_without_a_dispatcher_is_an_error() -> None:
    agent = cairn.Cairn()
    assert agent.poll() == 1


def test_referenced_paths_picks_output_paths_not_target_urls() -> None:
    project = {
        "facts": [
            {"id": "origin"},
            {
                "id": "f001",
                "description": (
                    "Full report: /tmp/juice_weaknesses.md; raw evidence: /tmp/juice_evidence/. "
                    "Also wrote /home/kali/workspace/notes.md and /root/scan.json. "
                    "Target paths /rest/products/search, /ftp/ and /metrics are NOT files."
                ),
            },
        ]
    }
    paths = cairn._referenced_paths(project)
    assert "/tmp/juice_weaknesses.md" in paths
    assert "/tmp/juice_evidence" in paths  # trailing slash dropped, dir still copyable
    assert "/home/kali/workspace/notes.md" in paths
    assert "/root/scan.json" in paths
    # Target URL paths must not be treated as container files to copy out.
    assert not any(p.startswith(("/rest", "/ftp", "/metrics")) for p in paths)


def test_referenced_paths_dedupes_in_order() -> None:
    project = {
        "facts": [
            {"id": "f001", "description": "see /tmp/a.md and /tmp/a.md"},
            {"id": "f002", "description": "also /tmp/b.md"},
        ]
    }
    assert cairn._referenced_paths(project) == ["/tmp/a.md", "/tmp/b.md"]


def test_write_up_prefers_hinted_name_over_larger_plain_file(tmp_path: Path) -> None:
    saved = tmp_path / "cairn-container"
    saved.mkdir()
    (saved / "scratch.md").write_text("x" * 5000, encoding="utf-8")  # larger, but not a report
    (saved / "juice_findings.md").write_text("# Findings\n\n1. SQLi", encoding="utf-8")
    assert cairn._write_up(saved).startswith("# Findings")


def test_write_up_falls_back_to_largest_markdown(tmp_path: Path) -> None:
    saved = tmp_path / "cairn-container"
    (saved / "sub").mkdir(parents=True)
    (saved / "small.md").write_text("tiny", encoding="utf-8")
    (saved / "sub" / "big.md").write_text("# Big\n" + "detail " * 100, encoding="utf-8")
    assert cairn._write_up(saved).startswith("# Big")


def test_write_up_empty_when_no_markdown(tmp_path: Path) -> None:
    saved = tmp_path / "cairn-container"
    saved.mkdir()
    (saved / "evidence.json").write_text("{}", encoding="utf-8")
    assert cairn._write_up(saved) == ""
    assert cairn._write_up(tmp_path / "missing") == ""


def test_count_leads_ignores_numbers_that_are_not_an_enumeration() -> None:
    # A status code in the prose is not a finding Cairn claimed.
    facts = [{"description": "Server returned HTTP (200) and (404). Findings: (1) XSS (2) SQLi"}]
    assert cairn.count_leads(facts) == 2


def test_count_leads_reads_a_full_summary_enumeration() -> None:
    facts = [{"description": " ".join(f"({n}) item" for n in range(1, 15))}]
    assert cairn.count_leads(facts) == 14


def test_count_leads_stops_at_a_gap() -> None:
    assert cairn.count_leads([{"description": "(1) a (2) b (7) stray"}]) == 2


def test_count_leads_counts_an_unenumerated_fact_once() -> None:
    assert cairn.count_leads([{"description": "one observation, no markers"}]) == 1


def test_referenced_paths_rejects_traversal() -> None:
    # These paths come from text the model wrote and are then read out of the container.
    project = {
        "facts": [{"description": "saved /tmp/../etc/shadow and /home/kali/../../etc/passwd"}]
    }
    assert cairn._referenced_paths(project) == []


def test_referenced_paths_keeps_genuine_output_paths() -> None:
    project = {
        "facts": [
            {"description": "report at /tmp/evidence/report.md and /home/kali/workspace/out.json."}
        ]
    }
    assert cairn._referenced_paths(project) == [
        "/tmp/evidence/report.md",
        "/home/kali/workspace/out.json",
    ]
