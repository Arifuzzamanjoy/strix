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
