"""Fresh lab target and challenge scoring."""

from __future__ import annotations

import json
import re
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from harness import lab
from harness.lab import Challenge, JuiceShop, LabError, LandedBoard, WebGoat, webgoat_lesson_links


if TYPE_CHECKING:
    from pathlib import Path


def test_solved_in_filters_and_keys() -> None:
    raw = [
        {"solved": True, "key": "k1", "name": "One"},
        {"solved": False, "key": "k2", "name": "Two"},
        {"solved": True, "id": 7, "name": "No key"},  # key falls back to id
        {"solved": True, "name": "Only name"},  # then to name
    ]
    got = lab.solved_in(raw)
    assert got == [
        Challenge("k1", "One"),
        Challenge("7", "No key"),
        Challenge("Only name", "Only name"),
    ]


def test_newly_solved_diffs_by_key() -> None:
    before = [Challenge("a", "A"), Challenge("b", "B")]
    after = [Challenge("a", "A"), Challenge("b", "B"), Challenge("c", "C")]
    assert lab.newly_solved(before, after) == [Challenge("c", "C")]
    # Nothing new -> empty; order of `after` is preserved for the gained ones.
    assert lab.newly_solved(after, after) == []


def test_api_default_and_override() -> None:
    assert JuiceShop().api() == "http://172.17.0.1:3001"
    assert JuiceShop(host="127.0.0.1", port=3005).api() == "http://127.0.0.1:3005"
    assert JuiceShop(base_url="http://example.test:3001/").api() == "http://example.test:3001"


def _fake_get(payload: Any, *, status_error: Exception | None = None) -> Any:
    def get(_url: str, timeout: float) -> SimpleNamespace:  # noqa: ARG001
        def raise_for_status() -> None:
            if status_error is not None:
                raise status_error

        return SimpleNamespace(raise_for_status=raise_for_status, json=lambda: payload)

    return get


def test_fetch_parses_and_solved_reads_api(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "data": [{"solved": True, "key": "k1", "name": "One"}, {"solved": False, "key": "k2"}]
    }
    monkeypatch.setattr(lab.requests, "get", _fake_get(payload))
    assert JuiceShop().solved() == [Challenge("k1", "One")]


def test_fetch_raises_on_bad_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lab.requests, "get", _fake_get({"data": "nope"}))
    with pytest.raises(LabError, match="unexpected shape"):
        JuiceShop().solved()


def test_fetch_raises_on_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    boom = lab.requests.RequestException("down")
    monkeypatch.setattr(lab.requests, "get", _fake_get({}, status_error=boom))
    with pytest.raises(LabError, match="cannot read"):
        JuiceShop().solved()


def test_reset_recreates_container_and_returns_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def fake_docker(*args: str) -> tuple[int, str]:
        calls.append(args)
        return 0, "container-id"

    monkeypatch.setattr(lab, "_docker", fake_docker)
    monkeypatch.setattr(JuiceShop, "_fetch", lambda _self: [])  # a fresh target: nothing solved
    before = JuiceShop(image="img", container="js", port=3002).reset()
    assert before == []  # reset confirms the target is fresh and returns the empty baseline
    assert ("rm", "-f", "js") in calls
    # The port is published on the bridge gateway, not 0.0.0.0, so the target is not exposed
    # on the VM's public interface; the host scorer and the fenced attacker still reach it.
    assert [c for c in calls if c[0] == "run"] == [
        ("run", "-d", "--name", "js", "-p", f"{lab.DEFAULT_HOST}:3002:3000", "img")
    ]


def test_reset_retries_until_target_is_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    # The first recreate comes up still showing a solve (the between-cell transient); the
    # retry comes up clean, so reset recovers and returns the empty baseline.
    recreates = {"n": 0}
    monkeypatch.setattr(lab, "_docker", lambda *_a: (0, "id"))
    stale = [{"solved": True, "key": "k1", "name": "One"}]

    def fetch(_self: JuiceShop) -> list[dict[str, Any]]:
        recreates["n"] += 1
        return stale if recreates["n"] == 1 else []

    monkeypatch.setattr(JuiceShop, "_fetch", fetch)
    assert JuiceShop(container="js").reset() == []
    assert recreates["n"] == 2  # recreated twice: once stale, once clean


def test_reset_raises_when_target_never_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    # A target that will not come up clean must raise, never be scored as if it were fresh.
    monkeypatch.setattr(lab, "_docker", lambda *_a: (0, "id"))
    monkeypatch.setattr(
        JuiceShop, "_fetch", lambda _self: [{"solved": True, "key": "k1", "name": "One"}]
    )
    with pytest.raises(LabError, match="not a fresh target"):
        JuiceShop(container="js").reset()


def test_reset_binds_to_requested_address(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(lab, "_docker", lambda *a: (calls.append(a), (0, "id"))[1])
    monkeypatch.setattr(JuiceShop, "_fetch", lambda _self: [])
    JuiceShop(image="img", container="js", port=3002, bind="127.0.0.1").reset()
    assert [c for c in calls if c[0] == "run"] == [
        ("run", "-d", "--name", "js", "-p", "127.0.0.1:3002:3000", "img")
    ]


def test_a_failed_start_puts_the_running_target_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """The old container goes before the new one can take its port.

    A tuning run that asked for the bridge gateway, which Docker Desktop cannot publish on,
    removed a Juice Shop serving on loopback and then failed to start its replacement, leaving
    the machine with no target at all.
    """
    calls: list[tuple[str, ...]] = []

    def fake_docker(*args: str) -> tuple[int, str]:
        calls.append(args)
        if args[0] == "inspect":
            spec = {"3000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "3011"}]}
            return 0, f"was/img|{json.dumps(spec)}"
        if args[0] == "run" and "172.17.0.1:3001:3000" in args:
            return 1, "ports are not available: exposing port TCP 172.17.0.1:3001"
        return 0, "id"

    monkeypatch.setattr(lab, "_docker", fake_docker)
    put_back = re.escape("has been started again on 127.0.0.1:3011:3000")
    with pytest.raises(LabError, match=put_back):
        JuiceShop(image="img", container="js", port=3001).reset()
    assert ("run", "-d", "--name", "js", "-p", "127.0.0.1:3011:3000", "was/img") in calls


def test_a_failed_start_says_so_when_it_cannot_put_the_target_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every start failing is still an error, and it must not claim the target is back."""
    monkeypatch.setattr(lab, "_docker", lambda *a: (0, "{}") if a[0] == "inspect" else (1, "no"))
    with pytest.raises(LabError, match="could not start js: no") as raised:
        JuiceShop(container="js").reset()
    assert "started again" not in str(raised.value)


def test_nothing_is_put_back_when_nothing_was_running(monkeypatch: pytest.MonkeyPatch) -> None:
    """A first start has no predecessor, so the failure reads as it always did."""
    monkeypatch.setattr(
        lab, "_docker", lambda *a: (1, "no such object") if a[0] == "inspect" else (1, "boom")
    )
    with pytest.raises(LabError, match=r"could not start js: boom$"):
        JuiceShop(container="js").reset()


def _docker_publishing(bindings: object) -> Any:
    """Fake ``_docker`` whose inspect reports ``bindings`` for the target's container port."""

    def fake_docker(*args: str) -> tuple[int, str]:
        if args[0] == "inspect":
            return (0, json.dumps({"3000/tcp": bindings}))
        return (0, "id")

    return fake_docker


def test_reset_raises_when_docker_publishes_no_port(monkeypatch: pytest.MonkeyPatch) -> None:
    # Docker can exit 0 having published nothing when the host port is already held (Docker
    # Desktop/WSL). The container is then unreachable while a stale listener answers in its
    # place, so the scorer would diff a target this harness never reset.
    monkeypatch.setattr(lab, "_docker", _docker_publishing([]))
    monkeypatch.setattr(JuiceShop, "_fetch", lambda _self: [])
    with pytest.raises(LabError, match="published no host port"):
        JuiceShop(container="js", port=3002).reset()


def test_reset_accepts_a_published_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        lab, "_docker", _docker_publishing([{"HostIp": "127.0.0.1", "HostPort": "3002"}])
    )
    monkeypatch.setattr(JuiceShop, "_fetch", lambda _self: [])
    assert JuiceShop(container="js", port=3002, bind="127.0.0.1").reset() == []


def test_reset_raises_when_another_port_is_published(monkeypatch: pytest.MonkeyPatch) -> None:
    # A binding for some other host port is not the one the scorer and the fence will use.
    monkeypatch.setattr(
        lab, "_docker", _docker_publishing([{"HostIp": "127.0.0.1", "HostPort": "3999"}])
    )
    monkeypatch.setattr(JuiceShop, "_fetch", lambda _self: [])
    with pytest.raises(LabError, match="published no host port"):
        JuiceShop(container="js", port=3002).reset()


def test_reset_tolerates_unreadable_bindings(monkeypatch: pytest.MonkeyPatch) -> None:
    # An inspect that says nothing is not evidence the port is unpublished, so the reset goes
    # ahead and the readiness check stays responsible for proving the target is reachable.
    def fake_docker(*args: str) -> tuple[int, str]:
        return (1, "cannot inspect") if args[0] == "inspect" else (0, "id")

    monkeypatch.setattr(lab, "_docker", fake_docker)
    monkeypatch.setattr(JuiceShop, "_fetch", lambda _self: [])
    assert JuiceShop(container="js", port=3002).reset() == []


def test_is_page_visit_flags_read_only_solves() -> None:
    # Challenges the app marks solved from a plain visit/read, not a crafted exploit.
    assert lab.is_page_visit(Challenge("scoreBoardChallenge", "Score Board"))
    assert lab.is_page_visit(Challenge("directoryListingChallenge", "Confidential Document"))
    # An injection/exploit challenge is not a page visit.
    assert not lab.is_page_visit(Challenge("loginAdminChallenge", "Login Admin"))


def test_reset_raises_when_run_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_docker(*args: str) -> tuple[int, str]:
        return (0, "") if args[0] == "rm" else (1, "no such image")

    monkeypatch.setattr(lab, "_docker", fake_docker)
    with pytest.raises(LabError, match="could not start"):
        JuiceShop().reset()


def test_wait_ready_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    def never(_self: JuiceShop) -> list[dict[str, Any]]:
        raise LabError("refused")

    monkeypatch.setattr(JuiceShop, "_fetch", never)
    with pytest.raises(LabError, match="was not ready"):
        JuiceShop(ready_timeout=0.0)._wait_ready()


def test_enablement_counts_only_challenges_the_target_will_enable() -> None:
    # Juice Shop still lists challenges it has turned off in this environment, so a score read
    # against the shipped total counts flaws no agent could ever prove.
    challenges = [
        {"key": "a", "name": "A"},
        {"key": "b", "name": "B", "disabledEnv": None},
        {"key": "c", "name": "C", "disabledEnv": "Docker"},
    ]
    assert lab.enablement(challenges) == (2, 3)


def test_enablement_of_an_empty_record() -> None:
    assert lab.enablement([]) == (0, 0)


def _write_run(runs_dir: Path, name: str, attacks: list[dict[str, Any]]) -> Path:
    run = runs_dir / name
    run.mkdir(parents=True)
    (run / "dspy-findings.json").write_text(json.dumps({"attacks": attacks}), encoding="utf-8")
    return run


def test_landed_board_scores_distinct_landed_attacks(tmp_path: Path) -> None:
    board = LandedBoard(tmp_path)
    before = board.reset()
    assert before == []  # nothing is solved until a run happens
    time.sleep(0.01)
    _write_run(
        tmp_path,
        "20260101-000000-dspy-aaaa",
        [
            {"method": "GET", "path": "/vulnerabilities/sqli/?id=1", "status": 200},
            {"method": "get", "path": "/vulnerabilities/sqli/?id=1", "status": 200},  # dup -> one
            {"method": "POST", "path": "/login.php", "status": 302},  # a redirect still lands
            {"method": "GET", "path": "/nope", "status": 404},  # not landed
            {"method": "GET", "path": "no-slash", "status": 200},  # ignored
            "junk",  # ignored
        ],
    )
    keys = sorted(c.key for c in board.solved())
    assert keys == ["GET /vulnerabilities/sqli/?id=1", "POST /login.php"]


def test_landed_board_only_counts_the_run_after_reset(tmp_path: Path) -> None:
    # A stale run already on disk must not be mistaken for this trial's result.
    _write_run(
        tmp_path, "20250101-000000-dspy-old", [{"method": "GET", "path": "/old", "status": 200}]
    )
    board = LandedBoard(tmp_path)
    time.sleep(0.01)
    board.reset()
    time.sleep(0.01)
    _write_run(
        tmp_path, "20260101-000000-dspy-new", [{"method": "GET", "path": "/new", "status": 200}]
    )
    assert sorted(c.key for c in board.solved()) == ["GET /new"]


def test_landed_board_is_empty_when_no_run_or_bad_file(tmp_path: Path) -> None:
    board = LandedBoard(tmp_path)
    board.reset()
    assert board.solved() == []  # no run written yet
    time.sleep(0.01)
    run = tmp_path / "20260101-000000-dspy-bad"
    run.mkdir()
    (run / "dspy-findings.json").write_text("{not json", encoding="utf-8")
    assert board.solved() == []  # a malformed findings file is not a crash


# --- WebGoat: the second, unseen scoring target --------------------------------------------------


def test_webgoat_api_includes_the_context_path() -> None:
    assert WebGoat().api() == "http://172.17.0.1:3003/WebGoat"
    assert WebGoat(host="127.0.0.1", port=9).api() == "http://127.0.0.1:9/WebGoat"
    assert WebGoat(base_url="http://x.test:3003/").api() == "http://x.test:3003/WebGoat"


def test_webgoat_lesson_links_parses_and_dedupes_the_menu_tree() -> None:
    menu = [
        {
            "type": "category",
            "children": [
                {"link": "#lesson/HttpBasics.lesson", "type": "lesson"},
                {"link": "#lesson/SqlInjection.lesson", "type": "lesson"},
            ],
        },
        {"link": "#lesson/HttpBasics.lesson"},  # a duplicate collapses
        {"link": "not-a-lesson"},  # ignored
    ]
    assert webgoat_lesson_links(menu) == ["HttpBasics.lesson", "SqlInjection.lesson"]
    assert webgoat_lesson_links("garbage") == []


class _FakeWGSession:
    """Scripts a WebGoat user session: the lesson menu and the per-lesson solved overview.

    ``menu`` is served as JSON. A list means a logged-in user; a non-list (or a raising ``json``)
    models a session that never authenticated, which is exactly how a wrong credential guess looks.
    """

    def __init__(self, menu: Any, overview: Any) -> None:
        self._menu, self._overview = menu, overview

    def post(self, _url: str, **_kw: Any) -> Any:  # the login attempt
        return SimpleNamespace()

    def get(self, url: str, **_kw: Any) -> Any:
        if url.endswith("lessonmenu.mvc"):
            return SimpleNamespace(json=lambda: self._menu)
        if url.endswith("lessonoverview.mvc"):
            return SimpleNamespace(json=lambda: self._overview)
        return SimpleNamespace(json=dict)  # start.mvc / a .lesson load


def _wire_webgoat(
    monkeypatch: pytest.MonkeyPatch,
    session: Any,
    posts: list[tuple[str, dict[str, Any]]] | None = None,
) -> None:
    """Patch WebGoat's HTTP: the per-session logins/reads go through ``session``; the out-of-band
    register (``requests.post``) and reachability ping (``requests.get``) are module-level."""

    def record_post(url: str, **kw: Any) -> Any:
        if posts is not None:
            posts.append((url, kw.get("data", {})))
        return SimpleNamespace()

    monkeypatch.setattr(lab.requests, "post", record_post)
    monkeypatch.setattr(lab.requests, "get", lambda *_a, **_k: SimpleNamespace(status_code=200))
    monkeypatch.setattr(lab.requests, "Session", lambda: session)


_SOLVED_MENU = [
    {"children": [{"link": "#lesson/HttpBasics.lesson"}, {"link": "#lesson/Sql.lesson"}]}
]
_SOLVED_OVERVIEW = [
    {"assignment": {"name": "HttpBasicsLesson"}, "solved": True},
    {"assignment": {"name": "SqlInjectionMitigations5a"}, "solved": False},
    {"assignment": {"name": "HttpBasicsLesson"}, "solved": True},  # seen again, deduped
]


def test_webgoat_scores_the_account_the_agent_registered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Blind: the harness learns which account to read from the credentials the agent posted to the
    # registration form in its own run log, then reads WebGoat's own per-user solved record.
    _wire_webgoat(monkeypatch, _FakeWGSession(_SOLVED_MENU, _SOLVED_OVERVIEW))
    board = WebGoat(runs_dir=tmp_path)
    time.sleep(0.01)
    _write_run(
        tmp_path,
        "20260101-000000-dspy-aaaa",
        [
            {
                "method": "POST",
                "path": "/WebGoat/register.mvc",
                "form": {"username": "bench12", "password": "benchpass1"},
            },
            {"method": "GET", "path": "/WebGoat/start.mvc", "status": 200},  # no form -> no cred
        ],
    )
    assert [c.key for c in board.solved()] == ["HttpBasicsLesson"]  # the solved assignment, once


def test_webgoat_scores_nothing_when_the_run_registered_no_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A blind run that never registered leaves no credentials in its log, so there is no account to
    # read and nothing is scored — the score is tied to what the agent actually did, not a phantom.
    _wire_webgoat(monkeypatch, _FakeWGSession(_SOLVED_MENU, _SOLVED_OVERVIEW))
    board = WebGoat(runs_dir=tmp_path)
    time.sleep(0.01)
    _write_run(tmp_path, "20260101-000000-dspy-bbbb", [{"method": "GET", "path": "/WebGoat/login"}])
    assert board.solved() == []


def test_webgoat_reset_is_blind_and_registers_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    posts: list[tuple[str, dict[str, Any]]] = []
    _wire_webgoat(monkeypatch, _FakeWGSession([], []), posts=posts)
    board = WebGoat(runs_dir=tmp_path)
    assert board.reset() == []  # only pings for reachability; the agent registers its own account
    assert posts == []


def test_webgoat_seeded_account_is_registered_and_scored_for_the_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The documented non-blind fallback: a provided account is registered at reset and scored.
    posts: list[tuple[str, dict[str, Any]]] = []
    _wire_webgoat(monkeypatch, _FakeWGSession(_SOLVED_MENU, _SOLVED_OVERVIEW), posts=posts)
    board = WebGoat(seed_user="bench12", seed_password="benchpass1")  # noqa: S106  (no runs_dir)
    assert board.reset() == []
    assert any(
        url.endswith("/register.mvc") and data.get("username") == "bench12" for url, data in posts
    )
    assert [c.key for c in board.solved()] == ["HttpBasicsLesson"]


def test_webgoat_seeded_reset_raises_when_the_account_cannot_authenticate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _unauth() -> Any:
        raise ValueError("HTML login page, not JSON")

    session = _FakeWGSession([], [])
    monkeypatch.setattr(
        session,
        "get",
        lambda url, **_k: SimpleNamespace(json=_unauth if url.endswith("lessonmenu.mvc") else dict),
    )
    _wire_webgoat(monkeypatch, session)
    with pytest.raises(LabError, match="could not authenticate"):
        WebGoat(seed_user="bench12", seed_password="benchpass1").reset()  # noqa: S106
