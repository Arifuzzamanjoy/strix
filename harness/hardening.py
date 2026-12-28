"""How an agent container is confined, in one place for every adapter.

The fence already hardens the **gateway** — read-only root, no capabilities, no new privileges,
memory and pid caps (``fence.py``). The containers that run agent code had only the resource
caps from the scope: no dropped capabilities, no ``no-new-privileges``, a writable root
filesystem and root inside. That is backwards. The gateway runs code from this repo and holds
the model key; the agent container runs whatever a model decided to do next, which is the part
of the system whose behaviour nobody can enumerate in advance.

What this applies, and why each piece is here rather than in an adapter:

* **Every capability dropped**, with an explicit opt-in list. An agent that needs raw sockets
  says so; nothing gets ``NET_ADMIN`` by default.
* **``no-new-privileges``**, which stops a setuid binary in the image from regaining what the
  capability drop took away. Both the OWASP Docker cheat sheet and the CIS benchmark treat this
  as a baseline control, and it costs nothing.
* **A read-only root filesystem**, with writable paths declared instead of assumed. A read-only
  root is what turns "the agent wrote a file somewhere" from a question into a non-event.
* **Non-root inside**, when the image has a user to drop to.
* **The scope's own resource caps**, because a per-run memory/CPU/pid ceiling is isolation too:
  it is what stops one cell of a benchmark grid from taking the machine down with it.

The deliberate seam is ``keep``. A read-only container still has to leave its findings behind,
and *where* they are written decides whether they survive: a tmpfs mount is gone the moment the
container exits, and the harness copies findings out **after** the agent exits, so a tmpfs
``/out`` silently loses the whole measurement (verified on this host: ``docker cp`` reports
"could not find the file" for a tmpfs path after exit, and recovers it from an anonymous volume).
So ``keep`` paths become anonymous volumes, which outlive the process and are removed with the
container by ``remove(v=True)``, and ``scratch`` paths become tmpfs, which is the right choice
for anything that must *not* outlive it.

This module decides confinement only. It never decides what the container may reach: that is the
fence's internal network and the gateway's allowlist, and nothing here can widen them.

It also only covers the containers an adapter creates. Strix brings up its own sandbox through
``harness/strix_entry.py``, which passes the scope's memory, CPU and pid caps and nothing from
here, so a Strix run still has Docker's default capabilities, a writable root and root inside.
That is a gap, recorded here rather than left to be inferred from the adapter.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from harness.scope import Scope


# Dropped unless an adapter names what it needs. Docker grants a container a default capability
# set that includes CHOWN, SETUID, NET_RAW and more; an agent that only speaks HTTP needs none.
DROP_ALL = ("ALL",)
# Stops a setuid binary from regaining privileges the drop above removed.
NO_NEW_PRIVILEGES = ("no-new-privileges",)
# Enough for a Python process's own temporary files, small enough to be useless as storage.
SCRATCH_SIZE = "64m"
# Docker mounts a tmpfs root-owned and 0755, so a container that has dropped to a non-root user
# cannot write to its own scratch. That failure is quiet and expensive: the headless browser
# could not create a profile directory, spawned its crash handler with no database path, died
# on a SIGTRAP, and the run still reported a rendered page — with an empty DOM. Scratch mounts
# are therefore mounted like /tmp: writable by whoever is running, sticky so nothing can remove
# another user's files. Nothing else shares the mount namespace, so the mode grants no one new.
SCRATCH_MODE = "mode=1777"


def sandbox_kwargs(
    scope: Scope,
    *,
    read_only: bool = True,
    keep: Sequence[str] = (),
    scratch: Mapping[str, str] | None = None,
    cap_add: Sequence[str] = (),
    user: str = "",
) -> dict[str, Any]:
    """Docker keyword arguments confining one agent container.

    ``keep`` paths must survive the container's exit (findings the harness copies out
    afterwards), so they become anonymous volumes. ``scratch`` paths must not, so they become
    tmpfs. ``cap_add`` is the explicit opt-in for an adapter that genuinely needs a capability;
    ``user`` drops to a non-root user when the image provides one.
    """
    mounts = {"/tmp": f"size={SCRATCH_SIZE}"} if read_only else {}  # noqa: S108
    mounts.update(scratch or {})
    mounts = {path: _writable(options) for path, options in mounts.items()}
    kwargs: dict[str, Any] = {
        "mem_limit": scope.memory,
        "nano_cpus": int(scope.cpus * 1e9),
        "pids_limit": scope.pids,
        "cap_drop": list(DROP_ALL),
        "security_opt": list(NO_NEW_PRIVILEGES),
        "read_only": read_only,
    }
    if cap_add:
        kwargs["cap_add"] = list(cap_add)
    if mounts:
        kwargs["tmpfs"] = mounts
    if keep:
        # Anonymous volumes: written by the agent, readable after it exits, and removed with the
        # container (the fence removes with v=True), so nothing is left on the host.
        kwargs["volumes"] = list(keep)
    if user:
        kwargs["user"] = user
    return kwargs


def _writable(options: str) -> str:
    """Add the writable mode to a tmpfs option string, unless the caller set one."""
    if "mode=" in options:
        return options
    return f"{options},{SCRATCH_MODE}" if options else SCRATCH_MODE


def describe(kwargs: Mapping[str, Any]) -> str:
    """One line naming the confinement actually applied, for the run's own record."""
    caps = "+".join(kwargs.get("cap_add", ())) or "none"
    return (
        f"caps dropped={','.join(kwargs.get('cap_drop', ()))} added={caps} "
        f"no-new-privileges={'no-new-privileges' in kwargs.get('security_opt', ())} "
        f"read-only-root={bool(kwargs.get('read_only'))} "
        f"user={kwargs.get('user') or 'image default'} "
        f"mem={kwargs.get('mem_limit')} pids={kwargs.get('pids_limit')}"
    )
