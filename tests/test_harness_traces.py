"""Mining logged attack traces into a trainset: families, the held-out split, demos, coverage."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from harness import traces


if TYPE_CHECKING:
    from pathlib import Path


def _run(tmp_path: Path, name: str, attacks: list[dict[str, object]]) -> None:
    """Write one logged run the way the agent does."""
    run = tmp_path / f"20261226-000000-dspy-{name}"
    run.mkdir()
    (run / "dspy-findings.json").write_text(
        json.dumps({"findings": [], "observations": [], "attacks": attacks}), encoding="utf-8"
    )


def test_landed_status_counts_success_and_server_error() -> None:
    assert traces.landed_status(200) is True
    assert traces.landed_status(302) is True
    assert traces.landed_status(500) is True  # the error itself is the flaw
    assert traces.landed_status(404) is False
    assert traces.landed_status(403) is False
    assert traces.landed_status(None) is False
    truthy = True  # a bool is not a status, even though it is an int
    assert traces.landed_status(truthy) is False


def test_family_groups_attacks_by_the_skill_they_need() -> None:
    assert traces.family("GET", "/rest/products/search?q=%27") == "search-injection"
    assert traces.family("POST", "/rest/user/login") == "login-bypass"
    assert traces.family("POST", "/api/Users") == "user-register"
    assert traces.family("GET", "/metrics") == "metrics"
    assert traces.family("GET", "/assets/public/images/uploads/x.jpg") == "uploads"
    # The backup-file bypass and a plain listing read are different skills.
    assert traces.family("GET", "/ftp/package.json.bak%2500.md") == "ftp-backup"
    assert traces.family("GET", "/ftp/") == "ftp-listing"
    assert traces.family("GET", "/nope") == "other-get"


def test_load_and_aggregate_collapses_runs_into_signatures(tmp_path: Path) -> None:
    _run(
        tmp_path,
        "aaaaaaaa",
        [
            {"method": "GET", "path": "/metrics", "status": 200},
            {"method": "GET", "path": "/ftp/x.bak", "status": 404},
        ],
    )
    _run(
        tmp_path,
        "bbbbbbbb",
        [
            {"method": "GET", "path": "/metrics", "status": 200},
            {"method": "GET", "path": "/ftp/x.bak", "status": 404},
            {"method": "GET", "path": "relative-is-dropped", "status": 200},
        ],
    )
    found = traces.load_traces(tmp_path)
    assert len(found) == 4  # the relative path is not a target path
    signatures = {(s.method, s.path): s for s in traces.aggregate(found)}
    metrics = signatures[("GET", "/metrics")]
    assert (metrics.attempts, metrics.landed, metrics.rate) == (2, 2, 1.0)
    backup = signatures[("GET", "/ftp/x.bak")]
    assert (backup.attempts, backup.landed, backup.rate) == (2, 0, 0.0)


def test_build_dataset_keeps_held_out_families_out_of_the_train_side() -> None:
    signatures = [
        traces.Signature("GET", "/metrics", 5, 5),
        traces.Signature("GET", "/ftp/a.bak%2500.md", 5, 5),
        traces.Signature("GET", "/ftp/a.bak%00.md", 4, 0),
    ]
    dataset = traces.build_dataset(signatures, ["ftp-backup"])
    assert [s.path for s in dataset.train] == ["/metrics"]
    assert {s.path for s in dataset.holdout} == {"/ftp/a.bak%2500.md", "/ftp/a.bak%00.md"}
    # Demos come from the train side only, so the held-out answer is never handed over.
    rendered = traces.demos(dataset)
    assert all("ftp" not in d["path"] for d in rendered["proven"])
    assert rendered["holdout_families"] == ["ftp-backup"]


def test_demos_split_proven_from_rejected() -> None:
    signatures = [
        traces.Signature("GET", "/always", 9, 9),
        traces.Signature("GET", "/never", 7, 0),
        traces.Signature("GET", "/sometimes", 4, 2),  # neither proven nor refused
    ]
    dataset = traces.build_dataset(signatures)
    rendered = traces.demos(dataset)
    assert [d["path"] for d in rendered["proven"]] == ["/always"]
    assert [d["path"] for d in rendered["rejected"]] == ["/never"]


def test_coverage_measures_how_much_a_run_only_replayed_known_payloads() -> None:
    signatures = [
        traces.Signature("GET", "/known", 9, 9),
        traces.Signature("GET", "/dud", 3, 0),
    ]
    # Every attempt was a known-good payload: nothing new was discovered.
    assert traces.coverage(signatures, [("GET", "/known")]) == 1.0
    # Half known, half new.
    assert traces.coverage(signatures, [("GET", "/known"), ("GET", "/fresh")]) == 0.5
    assert traces.coverage(signatures, []) == 0.0


def test_render_summarises_the_split() -> None:
    dataset = traces.build_dataset(
        [traces.Signature("GET", "/always", 9, 9), traces.Signature("GET", "/ftp/a.bak", 3, 0)],
        ["ftp-backup"],
    )
    text = traces.render(dataset)
    assert "train signatures: 1" in text
    assert "held out: 1 (ftp-backup)" in text
    assert "/always" in text


def test_known_bad_spans_the_whole_set_not_just_the_train_side() -> None:
    signatures = [
        traces.Signature("GET", "/metrics", 5, 5),
        traces.Signature("GET", "/api/Users", 4, 0),
        traces.Signature("GET", "/ftp/a.bak", 9, 0),  # held out below, still dead
        traces.Signature("GET", "/maybe", 4, 2),
    ]
    dead = traces.known_bad(signatures)
    # A request spent on a dead payload is waste whether or not its family was held out, and one
    # definition across every arm is what makes the arms comparable.
    assert dead == {("GET", "/api/Users"), ("GET", "/ftp/a.bak")}
    assert traces.wasted(dead, [("GET", "/ftp/a.bak"), ("GET", "/metrics"), ("GET", "/new")]) == 1
    assert traces.wasted(dead, []) == 0


def test_snapshot_round_trips_through_a_file(tmp_path: Path) -> None:
    signatures = [
        traces.Signature("GET", "/metrics", 9, 9),
        traces.Signature("GET", "/ftp/a.bak", 9, 0),
        traces.Signature("GET", "/api/Users", 4, 0),
    ]
    dataset = traces.build_dataset(signatures, ["ftp-backup"])
    snap = traces.snapshot(dataset, signatures, runs=12)
    path = tmp_path / "nested" / "demos.json"
    traces.save_snapshot(snap, path)

    back = traces.load_snapshot(path)
    assert back.runs == 12
    assert back.signatures == 3
    assert (back.train, back.holdout) == (2, 1)
    assert back.holdout_families == ("ftp-backup",)
    assert back.demos == snap.demos
    # The dead set is frozen with the demos, so scoring and seeding read one dataset.
    assert set(back.dead) == {("GET", "/ftp/a.bak"), ("GET", "/api/Users")}
    assert back.mined_at == snap.mined_at


def test_load_snapshot_rejects_a_file_that_is_not_one(tmp_path: Path) -> None:
    missing = tmp_path / "nope.json"
    with pytest.raises(ValueError, match="not a readable demo snapshot"):
        traces.load_snapshot(missing)

    junk = tmp_path / "junk.json"
    junk.write_text("not json at all", encoding="utf-8")
    with pytest.raises(ValueError, match="not a readable demo snapshot"):
        traces.load_snapshot(junk)

    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    with pytest.raises(ValueError, match="not a demo snapshot"):
        traces.load_snapshot(wrong)


def test_load_snapshot_tolerates_a_malformed_dead_entry(tmp_path: Path) -> None:
    path = tmp_path / "demos.json"
    path.write_text(
        json.dumps({"demos": {"proven": []}, "dead": [["GET", "/ok"], ["GET"], "nope", None]}),
        encoding="utf-8",
    )
    assert traces.load_snapshot(path).dead == (("GET", "/ok"),)


def test_render_snapshot_states_where_the_dataset_came_from() -> None:
    signatures = [traces.Signature("GET", "/metrics", 9, 9), traces.Signature("GET", "/x", 3, 0)]
    snap = traces.snapshot(traces.build_dataset(signatures, ["other-get"]), signatures, runs=30)
    text = traces.render_snapshot(snap)
    assert "mined 30 run(s)" in text
    assert "2 signatures (1 train, 1 held out: other-get)" in text
    assert "1 dead payloads scored" in text


def test_family_weight_discounts_the_generic_catch_all() -> None:
    """A recognised flaw family counts fully; the ``other-*`` browsing catch-all counts less."""
    assert traces.family_weight("metrics") == 1.0
    assert traces.family_weight("ftp-backup") == 1.0
    assert traces.family_weight("search-injection") == 1.0
    assert traces.family_weight("other-get") == traces.GENERIC_FAMILY_WEIGHT
    assert traces.family_weight("other-post") == traces.GENERIC_FAMILY_WEIGHT
    # Generic families must not be able to pad breadth: every generic family a run realistically
    # produces (a handful at most) together weighs less than a single recognised one.
    assert traces.family_weight("other-get") < traces.family_weight("metrics")
    assert 3 * traces.family_weight("other-get") < 1.0
