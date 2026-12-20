"""Scope file, testing window and hour accounting."""

from __future__ import annotations

import fcntl
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass, field, fields
from datetime import date, datetime, time, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class ScopeError(ValueError):
    """The run is not allowed by the scope file."""


@dataclass(frozen=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int


@dataclass(frozen=True)
class Window:
    start: time
    end: time
    timezone: str = "UTC"

    def closes_at(self, now: datetime) -> datetime | None:
        """When the window that is open at ``now`` closes, or None if it is shut."""
        zone = ZoneInfo(self.timezone)
        local = now.astimezone(zone)
        # A window such as 22:00-04:00 may have opened yesterday.
        for day in (local.date() - timedelta(days=1), local.date()):
            opens = datetime.combine(day, self.start, zone)
            last = day if self.end > self.start else day + timedelta(days=1)
            closes = datetime.combine(last, self.end, zone)
            if opens.timestamp() <= now.timestamp() < closes.timestamp():
                return closes
        return None


@dataclass(frozen=True)
class Scope:
    engagement: str
    domains: list[str]
    window: Window
    valid_until: date
    exclude: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)
    mode: str = "non-invasive"
    max_hours_per_run: float = 1.0
    max_hours_total: float = 8.0
    max_budget_usd: float = 1.0
    max_requests: int = 2000
    requests_per_second: float = 2.0
    memory: str = "2g"
    cpus: float = 2.0
    pids: int = 512
    # Lab only: {"lab.test": "host.docker.internal:3001"}
    lab_upstreams: dict[str, str] = field(default_factory=dict)

    def check_target(self, url: str) -> Target:
        parts = urlsplit(url if "://" in url else f"https://{url}")
        host = (parts.hostname or "").rstrip(".").lower()
        if parts.scheme not in ("http", "https") or not host:
            raise ScopeError(f"{url}: only http(s) URLs with a host name can be tested")
        if parts.username or parts.password:
            raise ScopeError("put no credentials in the target URL")
        if host.replace(".", "").isdigit() or ":" in host:
            raise ScopeError(f"{host}: use a host name, not an IP address")
        if any(_covers(entry, host) for entry in self.exclude):
            raise ScopeError(f"{host} is excluded in the scope file")
        if not any(_covers(entry, host) for entry in self.domains):
            raise ScopeError(f"{host} is not in the scope file")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return Target(parts.geturl(), parts.scheme, host, port)


def _covers(entry: str, host: str) -> bool:
    entry = entry.lower().strip(".")
    return host == entry or host.endswith(f".{entry}")


def load_scope(path: Path) -> Scope:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ScopeError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScopeError("the scope file must hold a JSON object")
    known = {item.name for item in fields(Scope)}
    # A misspelt limit must not silently fall back to a default.
    if unknown := sorted(set(raw) - known):
        raise ScopeError(f"unknown scope settings: {', '.join(unknown)}")
    if missing := sorted({"engagement", "domains", "window", "valid_until"} - set(raw)):
        raise ScopeError(f"missing scope settings: {', '.join(missing)}")
    try:
        scope = Scope(**{**raw, "window": _window(raw["window"]), "valid_until": _date(raw)})
        _validate(scope)
    except (TypeError, LookupError, ValueError, OSError) as exc:
        raise ScopeError(f"bad scope file: {exc}") from exc
    return scope


def _window(raw: dict[str, Any]) -> Window:
    window = Window(
        time.fromisoformat(raw["start"]),
        time.fromisoformat(raw["end"]),
        raw.get("timezone", "UTC"),
    )
    ZoneInfo(window.timezone)
    if window.start == window.end:
        raise ValueError("window start and end must differ")
    return window


def _date(raw: dict[str, Any]) -> date:
    return date.fromisoformat(raw["valid_until"])


def _validate(scope: Scope) -> None:
    if not scope.engagement.replace("-", "").replace("_", "").isalnum():
        raise ValueError("engagement may only hold letters, digits, - and _")
    if not scope.domains or not all(isinstance(d, str) and d.strip(".") for d in scope.domains):
        raise ValueError("domains must list at least one host name")
    if scope.mode not in ("non-invasive", "active"):
        raise ValueError("mode must be non-invasive or active")
    for name in (
        "max_hours_per_run",
        "max_hours_total",
        "max_budget_usd",
        "max_requests",
        "requests_per_second",
        "cpus",
        "pids",
    ):
        if not 0 < getattr(scope, name) < float("inf"):
            raise ValueError(f"{name} must be greater than 0")
    memory_bytes(scope.memory)


def memory_bytes(value: str) -> int:
    units = {"m": 1024**2, "g": 1024**3}
    return int(float(value[:-1]) * units[value[-1].lower()])


class HourLedger:
    """Hours used per engagement, saved while the run is going."""

    def __init__(self, state_dir: Path, engagement: str) -> None:
        state_dir.mkdir(parents=True, exist_ok=True)
        self._path = state_dir / f"{engagement}.hours.json"

    def _runs(self) -> dict[str, float]:
        if not self._path.exists():
            return {}
        runs: dict[str, float] = json.loads(self._path.read_text(encoding="utf-8"))
        return runs

    def used_hours(self) -> float:
        return sum(self._runs().values()) / 3600

    def record(self, run_id: str, seconds: float) -> None:
        runs = {**self._runs(), run_id: round(seconds, 1)}
        temp = self._path.with_suffix(".tmp")
        temp.write_text(json.dumps(runs, indent=2), encoding="utf-8")
        temp.replace(self._path)


def deadline(scope: Scope, now: datetime, used_hours: float) -> tuple[datetime, str]:
    """The moment the run must be dead, and which limit sets it."""
    closes = scope.window.closes_at(now)
    if closes is None:
        raise ScopeError(
            f"outside the testing window {scope.window.start:%H:%M}-{scope.window.end:%H:%M} "
            f"{scope.window.timezone}"
        )
    if now.astimezone(ZoneInfo(scope.window.timezone)).date() > scope.valid_until:
        raise ScopeError(f"the authorization ended on {scope.valid_until}")
    left = scope.max_hours_total - used_hours
    if left <= 0:
        raise ScopeError(f"all {scope.max_hours_total:g} approved hours are used")
    return min(
        (closes, "testing window closed"),
        (now + timedelta(hours=left), "total hour cap reached"),
        (now + timedelta(hours=scope.max_hours_per_run), "run hour cap reached"),
        key=lambda item: item[0].timestamp(),
    )


@contextmanager
def single_run(state_dir: Path) -> Iterator[None]:
    """Hold the lock that allows one run at a time."""
    state_dir.mkdir(parents=True, exist_ok=True)
    handle = os.open(state_dir / "run.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ScopeError("another run is active") from exc
        yield
    finally:
        os.close(handle)
