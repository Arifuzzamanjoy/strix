"""Scope file, window, hour cap and lock."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest

from harness.frameworks.base import RunContext
from harness.frameworks.strix import JUDGE_MODEL, config_env
from harness.scope import HourLedger, ScopeError, deadline, load_scope, memory_bytes, single_run


if TYPE_CHECKING:
    from pathlib import Path

    from harness.scope import Scope


def make(tmp_path: Path, **changes: Any) -> Scope:
    raw = {
        "engagement": "demo",
        "domains": ["example.com"],
        "exclude": ["pay.example.com"],
        "valid_until": "2026-12-31",
        "window": {"start": "09:00", "end": "18:00", "timezone": "Asia/Dhaka"},
        "max_hours_per_run": 1,
        "max_hours_total": 2,
        **changes,
    }
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({k: v for k, v in raw.items() if v is not None}))
    return load_scope(path)


def test_targets_in_scope(tmp_path: Path) -> None:
    scope = make(tmp_path)
    assert scope.check_target("https://example.com/a").port == 443
    assert scope.check_target("http://App.Example.com:8080").host == "app.example.com"


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com.evil.test",
        "https://notexample.com",
        "https://pay.example.com",
        "https://api.pay.example.com",
        "https://example.com@evil.test",
        "https://203.0.113.5",
        "https://[2001:db8::1]",
        "ftp://example.com",
    ],
)
def test_targets_out_of_scope(tmp_path: Path, url: str) -> None:
    with pytest.raises(ScopeError):
        make(tmp_path).check_target(url)


@pytest.mark.parametrize(
    "changes",
    [
        {"max_hour_total": 1},
        {"valid_until": None},
        {"domains": []},
        {"mode": "passive"},
        {"max_hours_total": 0},
        {"memory": ""},
        {"engagement": "../x"},
        {"window": {"start": "09:00", "end": "18:00", "timezone": "Mars/Base"}},
    ],
)
def test_bad_scope_file_is_refused(tmp_path: Path, changes: dict[str, Any]) -> None:
    with pytest.raises(ScopeError):
        make(tmp_path, **changes)


def at(hour: int, minute: int = 0, day: int = 20) -> datetime:
    return datetime(2026, 12, day, hour, minute, tzinfo=UTC)


def test_deadline_uses_the_tightest_limit(tmp_path: Path) -> None:
    scope = make(tmp_path)
    # 18:00 in Dhaka is 12:00 UTC.
    assert deadline(scope, at(5), 0) == (at(6), "run hour cap reached")
    assert deadline(scope, at(5), 1.5) == (at(5, 30), "total hour cap reached")
    stop, reason = deadline(scope, at(11, 45), 0)
    assert (stop.timestamp(), reason) == (at(12).timestamp(), "testing window closed")


@pytest.mark.parametrize(("now", "used"), [(at(2), 0.0), (at(12), 0.0), (at(5), 2.0)])
def test_no_run_without_time(tmp_path: Path, now: datetime, used: float) -> None:
    with pytest.raises(ScopeError):
        deadline(make(tmp_path), now, used)


def test_expired_authorization(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="authorization ended"):
        deadline(make(tmp_path, valid_until="2026-12-19"), at(5), 0)


def test_window_over_midnight(tmp_path: Path) -> None:
    window = make(tmp_path, window={"start": "22:00", "end": "04:00"}).window
    assert window.closes_at(at(23)) == at(4, day=21)
    assert window.closes_at(at(3)) == at(4)
    assert window.closes_at(at(12)) is None


def test_hours_add_up_across_runs(tmp_path: Path) -> None:
    HourLedger(tmp_path, "demo").record("a", 100)
    ledger = HourLedger(tmp_path, "demo")
    ledger.record("a", 1800)
    ledger.record("b", 1800)
    assert ledger.used_hours() == 1


def test_one_run_at_a_time(tmp_path: Path) -> None:
    with single_run(tmp_path), pytest.raises(ScopeError, match="another run"), single_run(tmp_path):
        pass


def test_memory_units() -> None:
    assert memory_bytes("2g") == 2 * 1024**3
    assert memory_bytes("512m") == 512 * 1024**2


def test_strix_gets_a_judge_that_allows_reasoning_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def env(mode: str) -> dict[str, str]:
        run = RunContext(
            "r",
            tmp_path,
            make(tmp_path, mode=mode),
            [],
            None,
            "openrouter/z-ai/glm-5.3",
            "key",
            None,
            60,
        )  # type: ignore[arg-type]
        return config_env(run)

    assert env("non-invasive")["STRIX_ACTION_APPROVAL_MODEL"] == JUDGE_MODEL
    assert "STRIX_ACTION_APPROVALS" not in env("active")
    monkeypatch.setenv("HARNESS_JUDGE_MODEL", "openrouter/other/judge")
    assert env("non-invasive")["STRIX_ACTION_APPROVAL_MODEL"] == "openrouter/other/judge"
