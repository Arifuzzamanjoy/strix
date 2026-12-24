"""What a framework has to provide to run behind the fence."""

from __future__ import annotations

import os
import signal
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar


if TYPE_CHECKING:
    from pathlib import Path

    from harness.fence import Fence
    from harness.scope import Scope, Target


@dataclass(frozen=True)
class RunContext:
    run_id: str
    run_dir: Path
    scope: Scope
    targets: list[Target]
    fence: Fence
    model: str
    api_key: str
    api_base: str | None
    seconds: int

    def rules(self) -> str:
        """The same limits the gateway enforces, told to the agent."""
        urls = ", ".join(target.url for target in self.targets)
        text = (
            f"Only test {urls}. No other host is reachable. "
            "No denial-of-service, load testing or brute force. "
            "Port scans do not work here: a gateway answers for the target. "
            "An HTTP 403 with an X-Gateway header comes from that gateway, not from the target."
        )
        if self.scope.mode == "non-invasive":
            text += (
                " This is a non-invasive assessment: use only GET, HEAD and OPTIONS without a body."
                " Do not log in, change data, or send payloads that could alter state or slow the"
                " service. Report weaknesses from what you can observe."
            )
        if self.scope.exclude_paths:
            text += f" Never request these paths: {', '.join(self.scope.exclude_paths)}."
        return text


@dataclass(frozen=True)
class Manifest:
    """What an adapter declares about itself, for the registry and the license gate.

    ``kind`` is how it plugs in: a ``peer`` runs an agent against the target, an
    ``optimizer`` wraps a peer and tunes it (see ``harness.optimize``), a ``provider`` is a
    model or substrate rather than a standalone agent. ``external`` marks code or an image
    installed separately and never vendored here (Cairn). ``commercial_ok`` is False for a
    research-only license; the runner then refuses unless the operator opts in.
    """

    name: str
    kind: str = "peer"
    license: str = "unknown"
    external: bool = False
    commercial_ok: bool = True
    homepage: str = ""


@dataclass
class Outcome:
    """Results in one shape for every framework."""

    summary: dict[str, str] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    cost_usd: float | None = None
    note: str = ""
    # Set when the framework stopped itself early, for example at its budget.
    cut_short: str = ""
    # The adapter's own count of claimed weaknesses ("unproven suspicions"); each adapter
    # counts them from its own output, so the benchmark needs no per-framework parsing.
    leads: int | None = None


class Framework(ABC):
    name: ClassVar[str]
    manifest: ClassVar[Manifest]
    # True when the agent calls the model from inside its container.
    needs_llm_route: ClassVar[bool] = False

    def __init__(self) -> None:
        self._processes: list[subprocess.Popen[bytes]] = []

    @abstractmethod
    def problems(self) -> list[str]:
        """What is missing before this framework can run."""

    @abstractmethod
    def start(self, run: RunContext) -> None:
        """Start the framework and return at once."""

    @abstractmethod
    def poll(self) -> int | None:
        """Exit code once finished (0 is success), else None."""

    @abstractmethod
    def collect(self, run: RunContext) -> Outcome:
        """Read the results. Also called after the run was cut short."""

    def stop(self) -> None:
        """Kill every process this adapter started."""
        for sig, grace in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
            for process in self._processes:
                if _group_alive(process.pid):
                    os.killpg(process.pid, sig)
            for process in self._processes:
                try:
                    process.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    continue

    def spawn(
        self, run: RunContext, command: list[str], log: str, env: dict[str, str], cwd: Path
    ) -> subprocess.Popen[bytes]:
        # `timeout` keeps the limit even if the harness itself is killed.
        limit = ["timeout", "--kill-after=10", str(run.seconds)]
        with (run.run_dir / log).open("ab") as output:
            process = subprocess.Popen(  # noqa: S603
                [*limit, *command],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        self._processes.append(process)
        return process


def _group_alive(pid: int) -> bool:
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    return True
