"""Command line for the guarded runner."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import sys
import time
from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests
from dotenv import dotenv_values

from harness import compare, evidence, passive
from harness.fence import (
    IMAGE,
    LABEL,
    Fence,
    FenceError,
    LlmRoute,
    docker_problems,
    remove_resources,
)
from harness.frameworks import FRAMEWORKS, Outcome, RunContext
from harness.report import verdict, write_reports
from harness.scope import (
    HourLedger,
    Scope,
    ScopeError,
    Target,
    deadline,
    load_scope,
    memory_bytes,
    single_run,
)
from strix.runtime.docker_connection import connect_docker


if TYPE_CHECKING:
    from harness.frameworks import Framework


ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = ROOT / ".pentest-state"
RUNS_DIR = ROOT / "pentest_runs"
ENV_PATH = ROOT / ".env"
CONFIG_PATH = Path.home() / ".strix" / "cli-config.json"


def say(text: str) -> None:
    sys.stdout.write(f"{text}\n")
    sys.stdout.flush()


def model_settings() -> tuple[str, str, str | None]:
    """Model, key and optional base URL: environment, then .env, then the Strix config."""
    stored: dict[str, str] = {}
    if CONFIG_PATH.exists():
        stored = json.loads(CONFIG_PATH.read_text(encoding="utf-8")).get("env", {})
    # An empty line in .env means "not set", so it must not hide a saved value.
    local = {name: value for name, value in dotenv_values(ENV_PATH).items() if value}
    merged = {**stored, **local, **os.environ}
    return merged.get("STRIX_LLM", ""), merged.get("LLM_API_KEY", ""), merged.get("LLM_API_BASE")


def free_memory() -> int:
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    return 0


def key_status(key: str) -> dict[str, Any]:
    """OpenRouter's record of the key: limit, what is left and what it has spent."""
    try:
        response = requests.get(
            "https://openrouter.ai/api/v1/key",
            headers={"Authorization": f"Bearer {key}"},
            timeout=20,
        )
        response.raise_for_status()
        data: dict[str, Any] = response.json()["data"]
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return {}
    return data


def key_credit(key: str) -> float | None:
    """What the OpenRouter key may still spend, or None when it has no limit or can't be read."""
    left = key_status(key).get("limit_remaining")
    return None if left is None else float(left)


def key_spent(key: str) -> float | None:
    spent = key_status(key).get("usage")
    return None if spent is None else float(spent)


def problems(scope: Scope, framework: Framework) -> list[str]:
    found = docker_problems(connect_docker()) + framework.problems()
    model, key, _ = model_settings()
    if not model.startswith("openrouter/"):
        found.append(f"the model must go through OpenRouter (STRIX_LLM is {model or 'unset'!r})")
    if not key:
        found.append("no API key set (LLM_API_KEY)")
    elif (left := key_credit(key)) is not None and left < scope.max_budget_usd:
        found.append(
            f"the OpenRouter key has ${left:.4f} of its spend limit left, "
            f"less than this scope's budget of ${scope.max_budget_usd}"
        )
    if free_memory() < memory_bytes(scope.memory):
        free = free_memory() // 1024**2
        found.append(f"only {free} MB memory free, the sandbox may use {scope.memory}")
    return found


def apply_cairn_image(args: argparse.Namespace) -> None:
    """Point the Cairn adapter at the image a run will actually use.

    ``harness check --framework cairn`` otherwise looks for Cairn's default image and reports
    it missing even when the benchmark (or this run) uses the slim ``cairn_image``. Passing
    ``--cairn-image`` sets the env var the adapter reads, so check and run agree with the bench.
    """
    image = getattr(args, "cairn_image", None)
    if image:
        os.environ["CAIRN_IMAGE"] = image


def cmd_check(args: argparse.Namespace) -> int:
    apply_cairn_image(args)
    scope = load_scope(args.scope)
    found = problems(scope, FRAMEWORKS[args.framework]())
    try:
        used = HourLedger(STATE_DIR, scope.engagement).used_hours()
        stop_at, reason = deadline(scope, datetime.now(UTC), used)
        say(f"a run started now would stop by {stop_at:%Y-%m-%d %H:%M %Z} ({reason})")
    except ScopeError as exc:
        found.append(str(exc))
    for problem in found:
        say(f"MISSING  {problem}")
    if not found:
        say("ready")
    return 1 if found else 0


def gateway_llm_cost(log: list[dict[str, Any]], *, routed: bool = True) -> float | None:
    """What this run's model calls cost, as the gateway measured them.

    None when the framework does not call the model through the gateway at all: Strix talks to
    OpenRouter directly, so the gateway has nothing to measure and 0.0 would read as "this run
    was free". The benchmark prefers this figure over the key's own meter, so a zero here showed
    every Strix cell as $0.0000 and left Strix out of the grid total whenever the usage API
    could not be read.

    None also when the gateway forwarded model calls but the provider reported no cost for any
    of them, so a missing figure is never shown as $0.00 spent. A routed run with no model calls
    at all costs nothing, which is 0.0 rather than unknown.
    """
    if not routed:
        return None
    llm = [
        entry for entry in log if entry.get("kind") == "llm" and entry.get("event") == "forwarded"
    ]
    if not llm:
        return 0.0
    costs = [entry["cost"] for entry in llm if isinstance(entry.get("cost"), (int, float))]
    return round(sum(costs), 6) if costs else None


def apply_budget_cap(scope: Scope, max_budget: float | None) -> Scope:
    """Lower the per-run model budget to ``max_budget`` when that is the tighter limit.

    The benchmark passes the budget its grid has left, so a single run can never spend
    more than the grid can still afford, however much the scope file alone would allow.
    """
    if max_budget is None:
        return scope
    return replace(scope, max_budget_usd=min(scope.max_budget_usd, max_budget))


def license_gate(framework: Framework, *, allow_noncommercial: bool) -> None:
    """Refuse a research-only framework unless the operator has opted in."""
    manifest = getattr(framework, "manifest", None)
    if manifest is not None and not manifest.commercial_ok and not allow_noncommercial:
        raise ScopeError(
            f"{framework.name} is licensed for research use only ({manifest.license}); "
            "pass --allow-noncommercial to run it anyway"
        )


def cmd_run(args: argparse.Namespace) -> int:
    apply_cairn_image(args)
    scope = apply_budget_cap(load_scope(args.scope), args.max_budget)
    targets = [scope.check_target(url) for url in args.target]
    framework = FRAMEWORKS[args.framework]()
    license_gate(framework, allow_noncommercial=args.allow_noncommercial)
    ledger = HourLedger(STATE_DIR, scope.engagement)
    with single_run(STATE_DIR):
        started = datetime.now(UTC)
        stop_at, limit = deadline(scope, started, ledger.used_hours())
        if found := problems(scope, framework):
            raise ScopeError("; ".join(found))
        say(f"targets: {', '.join(t.url for t in targets)}  mode: {scope.mode}")
        say(f"hard stop: {stop_at:%Y-%m-%d %H:%M:%S %Z} ({limit})")
        if args.dry_run:
            return 0
        return _guarded_run(scope, targets, framework, ledger, started, stop_at, limit)


def _guarded_run(
    scope: Scope,
    targets: list[Target],
    framework: Framework,
    ledger: HourLedger,
    started: datetime,
    stop_at: datetime,
    limit: str,
) -> int:
    run_id = secrets.token_hex(4)
    run_dir = RUNS_DIR / f"{started:%Y%m%d-%H%M%S}-{framework.name}-{run_id}"
    run_dir.mkdir(parents=True)
    model, key, base = model_settings()
    fence = Fence(run_id, scope, targets, stop_at)
    seconds = max(1, int((stop_at - started).total_seconds()))
    run = RunContext(run_id, run_dir, scope, targets, fence, model, key, base, seconds)
    ended, outcome, log = "stopped by an error", Outcome(), []
    # The framework's own figure can miss calls it makes on the side, such as
    # Strix's approval judge. The key's total spend counts everything.
    spent_before = key_spent(key)
    try:
        fence.up(LlmRoute(key, scope.max_budget_usd) if framework.needs_llm_route else None)
        framework.start(run)
        say(f"running {framework.name}, output in {run_dir}")
        ended = _watch(framework, fence, ledger, run_id, started, stop_at, limit)
    except KeyboardInterrupt:
        ended = "stopped by the operator"
    finally:
        # A second Ctrl-C must not leave a sandbox behind.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            framework.stop()
        finally:
            log = fence.requests()
            fence.down()
            elapsed = (datetime.now(UTC) - started).total_seconds()
            ledger.record(run_id, elapsed)
    with (run_dir / "requests.jsonl").open("w", encoding="utf-8") as output:
        output.writelines(json.dumps(entry) + "\n" for entry in log)
    outcome = framework.collect(run)
    if ended == "finished" and outcome.cut_short:
        ended = outcome.cut_short
    spent_after = key_spent(key)
    key_spend = None
    if spent_before is not None and spent_after is not None:
        key_spend = round(spent_after - spent_before, 6)
    counts = Counter(entry["event"] for entry in log if entry.get("kind") == "target")
    gateway_spend = gateway_llm_cost(log, routed=framework.needs_llm_route)
    result: dict[str, Any] = {
        "run_id": run_id,
        "engagement": scope.engagement,
        "framework": framework.name,
        "model": model,
        "mode": scope.mode,
        "targets": [target.url for target in targets],
        "started": started.isoformat(timespec="seconds"),
        "minutes": round(elapsed / 60, 1),
        "ended": ended,
        "verdict": verdict(ended, counts["forwarded"]),
        "requests": {name: counts[name] for name in ("forwarded", "blocked", "failed")},
        "cost_usd": outcome.cost_usd,
        "key_spend_usd": key_spend,
        # What the gateway billed for this run's own model calls, summed from the provider's
        # per-response figure. Unlike key_spend_usd it does not depend on an account-wide meter
        # catching up, so a short cheap run reports its real cost instead of 0.0. It is null for
        # a framework that calls the model itself, which gateway_routed records.
        "gateway_spend_usd": gateway_spend,
        "gateway_routed": framework.needs_llm_route,
        "leads": outcome.leads,
        "note": outcome.note,
        "summary": outcome.summary,
        "findings": outcome.findings,
    }
    report = write_reports(run_dir, result)
    evidence.write(run_dir / "evidence.jsonl", evidence.for_run(run_dir))
    say(f"ended: {ended}. {result['verdict']}")
    say(f"report: {report}")
    return 0 if ended == "finished" else 3


def _watch(
    framework: Framework,
    fence: Fence,
    ledger: HourLedger,
    run_id: str,
    started: datetime,
    stop_at: datetime,
    limit: str,
) -> str:
    while True:
        now = datetime.now(UTC)
        ledger.record(run_id, (now - started).total_seconds())
        if now >= stop_at:
            return limit
        if (code := framework.poll()) is not None:
            return "finished" if code == 0 else f"framework failed (exit {code}, see framework.log)"
        if not fence.alive():
            return limit if datetime.now(UTC) >= stop_at else "the gateway stopped"
        time.sleep(min(2.0, max(0.1, (stop_at - now).total_seconds())))


def cmd_verify_fence(_args: argparse.Namespace) -> int:
    """Try to break out of the fence using only throwaway local containers."""
    client = connect_docker()
    if found := docker_problems(client):
        raise FenceError("; ".join(found))
    run_id = secrets.token_hex(4)
    lab = f"pt-{run_id}-lab"
    stop_at = datetime.now(UTC) + timedelta(minutes=5)
    scope = Scope("fence-check", ["lab.test"], None, stop_at.date())  # type: ignore[arg-type]
    scope = replace(scope, requests_per_second=20, lab_upstreams={"lab.test": f"{lab}:8000"})
    leaks: list[str] = []
    with single_run(STATE_DIR):
        try:
            client.containers.run(
                IMAGE,
                name=lab,
                entrypoint=["python3", "-m", "http.server", "8000", "-d", "/usr/share/doc"],
                command=[],
                labels={LABEL: run_id},
                network="none",
                mem_limit="128m",
                detach=True,
            )
            client.networks.get("none").disconnect(lab)
            for url in ("http://lab.test", "https://lab.test"):
                fence = Fence(run_id, scope, [scope.check_target(url)], stop_at)
                try:
                    fence.up(connect_to=lab)
                    leaks += fence.probe()
                finally:
                    for suffix in ("gateway", "sandbox"):
                        _remove_one(client, f"pt-{run_id}-{suffix}")
                    _disconnect(client, run_id, lab)
        finally:
            remove_resources(client, run_id)
    for leak in leaks:
        say(f"LEAK  {leak}")
    if not leaks:
        say("fence holds: host, internet, DNS, other hosts and POST were all blocked")
    return 1 if leaks else 0


def _remove_one(client: Any, name: str) -> None:
    for container in client.containers.list(all=True, filters={"name": f"^{name}$"}):
        container.remove(force=True)


def _disconnect(client: Any, run_id: str, lab: str) -> None:
    for network in client.networks.list(filters={"label": f"{LABEL}={run_id}"}):
        if network.name.endswith("-out"):
            network.disconnect(lab, force=True)
        network.remove()


def cmd_discover(args: argparse.Namespace) -> int:
    found = passive.Discovery(args.domain)
    result = found.run()
    folder = args.out or RUNS_DIR / f"discovery-{found.domain}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "discovery.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (folder / "signoff.md").write_text(passive.signoff_sheet(result), encoding="utf-8")
    evidence.write(folder / "evidence.jsonl", found.evidence)
    say(f"{len(result['assets'])} hosts, {len(result['errors'])} failed lookups, in {folder}")
    return 1 if result["errors"] else 0


def cmd_compare(args: argparse.Namespace) -> int:
    runs = [compare.load_run(path) for path in args.run]
    found = json.loads(args.discovery.read_text(encoding="utf-8")) if args.discovery else None
    for path in compare.write(compare.build(runs, found), args.out):
        say(f"wrote {path}")
    return 0


def cmd_cleanup(_args: argparse.Namespace) -> int:
    with single_run(STATE_DIR):
        removed = remove_resources(connect_docker())
    say("\n".join(f"removed {name}" for name in removed) or "nothing to remove")
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="harness", description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    for name, handler, text in (
        ("check", cmd_check, "report what is missing"),
        ("run", cmd_run, "run a framework behind the fence"),
        ("verify-fence", cmd_verify_fence, "test the fence with local containers"),
        ("cleanup", cmd_cleanup, "remove leftovers of a crashed run"),
        ("discover", cmd_discover, "passive discovery of a domain's public records"),
        ("compare", cmd_compare, "side-by-side report of several runs"),
    ):
        command = commands.add_parser(name, help=text)
        command.set_defaults(handler=handler)
        if name in ("check", "run"):
            command.add_argument("--scope", type=Path, default=Path("scope.json"))
            command.add_argument("--framework", choices=sorted(FRAMEWORKS), default="strix")
            command.add_argument(
                "--cairn-image",
                metavar="IMAGE",
                help="Cairn worker image to use, matching the benchmark's cairn_image "
                "(so check and run look for the image a run will actually pull)",
            )
        if name == "discover":
            command.add_argument("domain")
            command.add_argument("--out", type=Path)
        if name == "compare":
            command.add_argument("run", type=Path, nargs="+", help="run folders")
            command.add_argument("--discovery", type=Path, help="discovery.json to include")
            command.add_argument("--out", type=Path, default=RUNS_DIR / "comparison")
        if name == "run":
            command.add_argument("--target", action="append", required=True, metavar="URL")
            command.add_argument("--dry-run", action="store_true", help="check limits and exit")
            command.add_argument(
                "--max-budget",
                type=float,
                metavar="USD",
                help="cap the per-run model budget below the scope's value",
            )
            command.add_argument(
                "--allow-noncommercial",
                action="store_true",
                help="run a framework whose licence permits research use only",
            )
    return root


def _interrupt(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


def main() -> int:
    args = parser().parse_args()
    signal.signal(signal.SIGTERM, _interrupt)
    signal.signal(signal.SIGHUP, _interrupt)
    try:
        return int(args.handler(args))
    except (ScopeError, FenceError) as exc:
        say(f"refused: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
