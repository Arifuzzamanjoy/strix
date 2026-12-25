"""Fresh lab target and challenge scoring."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from harness import lab
from harness.lab import Challenge, JuiceShop, LabError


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
    assert calls[0] == ("rm", "-f", "js")
    # The port is published on the bridge gateway, not 0.0.0.0, so the target is not exposed
    # on the VM's public interface; the host scorer and the fenced attacker still reach it.
    assert calls[1] == ("run", "-d", "--name", "js", "-p", f"{lab.DEFAULT_HOST}:3002:3000", "img")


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
    assert calls[1] == ("run", "-d", "--name", "js", "-p", "127.0.0.1:3002:3000", "img")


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
