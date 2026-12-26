"""How agent containers are confined (harness.hardening): caps, privileges, root fs, scratch."""

from __future__ import annotations

from datetime import date, time

from harness import hardening
from harness.scope import Scope, Window


def _scope(**kwargs: object) -> Scope:
    window = Window(time(0, 0), time(23, 59))
    return Scope("t", ["juice.test"], window, date(2027, 1, 1), **kwargs)  # type: ignore[arg-type]


def test_every_capability_is_dropped_unless_an_adapter_asks() -> None:
    plain = hardening.sandbox_kwargs(_scope())
    assert plain["cap_drop"] == ["ALL"]
    assert "cap_add" not in plain  # nothing is granted by default
    assert plain["security_opt"] == ["no-new-privileges"]

    # An adapter that genuinely needs a capability names it, and still drops the rest.
    raw = hardening.sandbox_kwargs(_scope(), cap_add=["NET_RAW"])
    assert raw["cap_drop"] == ["ALL"]
    assert raw["cap_add"] == ["NET_RAW"]


def test_resource_caps_come_from_the_scope() -> None:
    kwargs = hardening.sandbox_kwargs(_scope(memory="512m", cpus=1.5, pids=64))
    assert kwargs["mem_limit"] == "512m"
    assert kwargs["nano_cpus"] == 1_500_000_000
    assert kwargs["pids_limit"] == 64


def test_a_read_only_root_still_gets_a_small_scratch() -> None:
    scratch = "/tmp"  # noqa: S108 (the container's own tmpfs, not a path on this machine)
    kwargs = hardening.sandbox_kwargs(_scope())
    assert kwargs["read_only"] is True
    assert kwargs["tmpfs"][scratch].startswith("size=")
    # Docker mounts a tmpfs root-owned 0755, which a container that dropped to a non-root user
    # cannot write to — the failure that killed the headless browser silently.
    assert "mode=1777" in kwargs["tmpfs"][scratch]


def test_scratch_paths_are_writable_but_a_caller_can_set_the_mode() -> None:
    kwargs = hardening.sandbox_kwargs(
        _scope(), scratch={"/home/agent": "size=256m", "/locked": "size=1m,mode=0700"}
    )
    assert kwargs["tmpfs"]["/home/agent"] == "size=256m,mode=1777"
    assert kwargs["tmpfs"]["/locked"] == "size=1m,mode=0700"  # an explicit mode is respected


def test_kept_paths_become_volumes_because_tmpfs_dies_with_the_container() -> None:
    # The harness copies findings out *after* the agent exits. A tmpfs path is gone by then
    # (verified against Docker: the copy reports the file missing), so anything that must
    # survive is an anonymous volume, removed with the container by remove(v=True).
    kwargs = hardening.sandbox_kwargs(_scope(), keep=["/out"])
    assert kwargs["volumes"] == ["/out"]
    assert "/out" not in kwargs["tmpfs"]


def test_a_writable_root_asks_for_no_scratch_of_its_own() -> None:
    kwargs = hardening.sandbox_kwargs(_scope(), read_only=False)
    assert kwargs["read_only"] is False
    assert "tmpfs" not in kwargs  # nothing to work around
    assert kwargs["cap_drop"] == ["ALL"]  # the rest of the confinement still applies


def test_user_is_only_set_when_the_image_has_one() -> None:
    assert "user" not in hardening.sandbox_kwargs(_scope())
    assert hardening.sandbox_kwargs(_scope(), user="agent")["user"] == "agent"


def test_describe_names_what_was_actually_applied() -> None:
    kwargs = hardening.sandbox_kwargs(_scope(memory="512m", pids=64), user="agent")
    text = hardening.describe(kwargs)
    assert "caps dropped=ALL added=none" in text
    assert "no-new-privileges=True" in text
    assert "read-only-root=True" in text
    assert "user=agent" in text
    assert "mem=512m pids=64" in text

    loose = hardening.describe(hardening.sandbox_kwargs(_scope(), read_only=False))
    assert "read-only-root=False" in loose
    assert "user=image default" in loose
