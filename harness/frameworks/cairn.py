"""Cairn adapter (https://github.com/oritera/Cairn, AGPL-3.0, not bundled here).

Cairn keeps a graph of facts. Its server and dispatcher run on the host, and its
agents run in one container per project. That container is created here first, on
the fenced network and with limits; the dispatcher then reuses it.
"""

from __future__ import annotations

import io
import json
import os
import posixpath
import re
import shutil
import socket
import tarfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests
import yaml
from docker import errors

from harness import hardening
from harness.fence import IMAGE, LABEL, LLM_HOST, LLM_PORT
from harness.frameworks.base import Framework, Manifest, Outcome
from strix.runtime.docker_connection import connect_docker


if TYPE_CHECKING:
    import subprocess

    from harness.frameworks.base import RunContext


CAIRN_IMAGE = "ghcr.io/oritera/cairn-worker-container:latest"
CONTAINER_PREFIX = "cairn-dispatch-"
CA_PATH = "/tmp/gateway-ca.crt"  # noqa: S108
# The worker writes its detailed report inside the container, which the fence removes
# before collect() runs. These are copied out first so more than the summary survives.
SAVED_DIR = "cairn-container"
# Default output dirs, plus any file/dir the worker names in its own facts (it tends to
# write wherever it likes, e.g. /tmp/..., and records the path in its write-up).
SAVED_PATHS = ("/home/kali/evidence", "/home/kali/workspace")
# Absolute paths under these roots, when a fact mentions one, are copied out too.
_PATH_RE = re.compile(r"/(?:tmp|root|app|workspace|home/[\w.-]+)(?:/[\w.-]+)+")
# Markdown that reads like the write-up, best first.
_REPORT_HINTS = ("report", "finding", "weakness", "summary", "assessment")
WRITE_UP_LIMIT = 200_000


def count_leads(facts: list[dict[str, Any]]) -> int:
    """Claimed weaknesses in Cairn's facts.

    Cairn usually records one summary fact that enumerates its findings as "(1) ... (N)",
    so count those markers; a fact with none counts as one finding. ``origin``/``goal`` are
    bookkeeping, not findings, and are excluded by the caller.

    Only an enumeration that starts at ``(1)`` and runs consecutively is counted. Taking every
    parenthesised number instead let anything else in the prose inflate the count — a mentioned
    status code ("returned (200) and (404)") added two findings that Cairn never claimed, which
    showed up in the benchmark's Unproven column as if it had.
    """
    total = 0
    for fact in facts:
        markers = {int(n) for n in re.findall(r"\((\d+)\)", str(fact.get("description", "")))}
        run = 0
        while run + 1 in markers:
            run += 1
        total += max(1, run)
    return total


class Cairn(Framework):
    name = "cairn"
    needs_llm_route = True
    manifest = Manifest(
        name="cairn",
        kind="peer",
        license="AGPL-3.0",
        external=True,
        commercial_ok=True,
        homepage="https://github.com/oritera/Cairn",
    )

    def __init__(self) -> None:
        super().__init__()
        root = Path(__file__).resolve().parents[2]
        self._source = Path(os.environ.get("CAIRN_DIR", root / ".cairn")).resolve()
        self._image = os.environ.get("CAIRN_IMAGE", CAIRN_IMAGE)
        self._mock = os.environ.get("CAIRN_MOCK") == "1"
        self._dispatcher: subprocess.Popen[bytes] | None = None
        self._api = ""
        self._project: dict[str, Any] = {}
        self._container: Any = None
        self._run_dir: Path | None = None

    def problems(self) -> list[str]:
        problems = []
        if not (self._source / "cairn" / "pyproject.toml").exists():
            problems.append("Cairn source not found (run setup.sh --with-cairn or set CAIRN_DIR)")
        if shutil.which("uv") is None:
            problems.append("uv is not on PATH")
        client = connect_docker()
        try:
            client.images.get(self._image)
        except errors.ImageNotFound:
            problems.append(f"image missing: {self._image} (run setup.sh --with-cairn)")
        others = client.containers.list(all=True, filters={"name": f"^{CONTAINER_PREFIX}"})
        if others:
            # Cairn's dispatcher deletes containers with this prefix that it does not know.
            problems.append(f"another Cairn container exists: {others[0].name}")
        return problems

    def start(self, run: RunContext) -> None:
        self._run_dir = run.run_dir
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self._api = f"http://127.0.0.1:{port}"
        database = run.run_dir / "cairn.db"
        self._cairn(run, "serve", "--port", str(port), "--db-path", str(database))
        self._wait_for_server()
        body = {
            "title": run.run_id,
            "origin": f"Authorized assessment of {', '.join(t.url for t in run.targets)}",
            "goal": "List the security weaknesses of the target, each with its evidence.",
            "hints": [{"content": run.rules(), "creator": "harness"}],
        }
        created = requests.post(f"{self._api}/projects", json=body, timeout=10)
        created.raise_for_status()
        self._project = created.json()
        self._create_container(run, self._project["project"]["id"])

        config = run.run_dir / "cairn-dispatch.yaml"
        config.write_text(yaml.safe_dump(self._dispatch_config(run)), encoding="utf-8")
        self._dispatcher = self._cairn(run, "dispatch", "--config", str(config))

    def _cairn(self, run: RunContext, *args: str) -> subprocess.Popen[bytes]:
        env = {k: v for k, v in os.environ.items() if k not in ("LLM_API_KEY", "VIRTUAL_ENV")}
        command = ["uv", "run", "--frozen", "--project", str(self._source / "cairn"), "cairn"]
        return self.spawn(run, [*command, *args], "framework.log", env, run.run_dir)

    def _wait_for_server(self) -> None:
        for _ in range(120):
            try:
                requests.get(f"{self._api}/projects", timeout=2).raise_for_status()
            except requests.RequestException:
                time.sleep(1)
            else:
                return
        raise RuntimeError("Cairn's server did not start, see framework.log")

    def _create_container(self, run: RunContext, project_id: str) -> None:
        client = run.fence.client
        container = client.containers.create(
            self._image,
            ["infinity"],
            entrypoint=["sleep"],
            name=f"{CONTAINER_PREFIX}{project_id}",
            labels={LABEL: run.run_id},
            network=run.fence.network,
            # Capabilities and privilege escalation are closed off here as they are for the
            # DSPy agent. The root filesystem stays writable: this is an external image running
            # its own server, and its writable paths are not ours to enumerate — claiming a
            # read-only root we cannot validate would be worse than saying so.
            **hardening.sandbox_kwargs(run.scope, read_only=False),
            environment={
                "CURL_CA_BUNDLE": CA_PATH,
                "SSL_CERT_FILE": CA_PATH,
                "REQUESTS_CA_BUNDLE": CA_PATH,
                "NODE_EXTRA_CA_CERTS": CA_PATH,
            },
        )
        # The gateway signs with the CA from the Strix image; this image must trust it too.
        source = client.containers.create(IMAGE, labels={LABEL: run.run_id})
        try:
            archive, _ = source.get_archive("/app/certs/ca.crt")
            data = b"".join(archive)
        finally:
            source.remove()
        container.put_archive("/tmp", _renamed(data, Path(CA_PATH).name))  # noqa: S108
        container.start()
        self._container = container

    def _dispatch_config(self, run: RunContext) -> dict[str, Any]:
        worker: dict[str, Any] = {
            "name": "worker",
            "type": "mock" if self._mock else "pi",
            "task_types": ["bootstrap", "reason", "explore"],
            "max_running": 1,
            "priority": 0,
            "env": {}
            if self._mock
            else {
                "PI_MODEL": run.model.removeprefix("openrouter/"),
                "PI_BASE_URL": f"http://{LLM_HOST}:{LLM_PORT}/api/v1",
                # The gateway adds the real key, so the agent never holds it.
                "PI_API_KEY": "set-by-gateway",
                "PI_PROVIDER_API": "openai-completions",
            },
        }
        return {
            "server": self._api,
            "runtime": {
                "interval": 3,
                "max_workers": 2,
                "max_running_projects": 1,
                "max_project_workers": 2,
                "healthcheck_timeout": 20,
                # The model route exists only inside the fence, so the host cannot check it.
                "worker_healthcheck": "disabled",
                "prompt_group": "mock" if self._mock else "default",
            },
            "tasks": {
                "bootstrap": {"timeout": 300, "conclude_timeout": 90},
                "reason": {"timeout": 300, "max_intents": 2},
                "explore": {"timeout": 300, "conclude_timeout": 90},
            },
            "container": {
                "image": self._image,
                "network_mode": run.fence.network,
                "completed_action": "stop",
            },
            "workers": [worker],
        }

    def poll(self) -> int | None:
        if self._dispatcher is None:
            return 1
        code = self._dispatcher.poll()
        self._refresh()
        completed = self._project["project"]["status"] == "completed"
        if code is not None:
            # The dispatcher exited. If the project already completed this is a normal end, so
            # a clean exit (code 0) must not be reported as an error; only an exit before the
            # project completes is a failure.
            return 0 if completed else (code or 1)
        return 0 if completed else None

    def _refresh(self) -> None:
        url = f"{self._api}/projects/{self._project['project']['id']}"
        try:
            response = requests.get(url, timeout=5)
            response.raise_for_status()
            self._project = response.json()
        except requests.RequestException:
            return

    def stop(self) -> None:
        if self._project:
            self._refresh()
        super().stop()
        # The fence removes this container next, so copy the write-up out while it exists.
        if self._container is not None and self._run_dir is not None:
            paths = [*SAVED_PATHS, *_referenced_paths(self._project)]
            _save_output(self._container, self._run_dir / SAVED_DIR, paths)

    def collect(self, run: RunContext) -> Outcome:
        if not self._project:
            return Outcome(note="Cairn created no project.")
        (run.run_dir / "cairn-project.json").write_text(
            json.dumps(self._project, indent=2), encoding="utf-8"
        )
        facts = [f for f in self._project["facts"] if f["id"] not in ("origin", "goal")]
        listed = "\n".join(f"- {fact['id']}: {fact['description']}" for fact in facts)
        write_up = _write_up(run.run_dir / SAVED_DIR)
        analysis = "\n\n".join(part for part in (listed, write_up) if part)
        note = f"Cairn recorded {len(facts)} facts. It does not rate severity, so a person must."
        if write_up:
            note += f" Its full write-up was copied to {SAVED_DIR}/."
        return Outcome(
            summary={"technical_analysis": analysis} if analysis else {},
            # Each fact is also a finding, so Cairn appears in the side-by-side comparison. It
            # rates no severity, so these carry none and the comparison shows them as not rated;
            # inventing one here would put a number on Cairn's work that Cairn never gave.
            # ``leads`` is unchanged: the benchmark table counts it its own way.
            findings=[
                {"title": fact["description"] or fact["id"], "id": fact["id"]} for fact in facts
            ],
            note=note,
            leads=count_leads(facts),
        )


def _referenced_paths(project: dict[str, Any]) -> list[str]:
    """Absolute output paths the worker named in its own facts, de-duplicated in order.

    These paths come out of text the model wrote, and each one is then read out of the worker
    container, so a traversal segment would reach files the worker never produced:
    ``/tmp/../etc/shadow`` matched the pattern and was copied into the run folder (and from
    there into the report) as if it were the worker's own output. Only paths that stay under
    one of the collected roots after normalising are kept.
    """
    seen: dict[str, None] = {}
    for fact in project.get("facts", []):
        for match in _PATH_RE.findall(str(fact.get("description", ""))):
            # Drop trailing sentence punctuation the greedy match may have pulled in
            # ("/tmp/evidence/." -> "/tmp/evidence", "/root/scan.json." -> "/root/scan.json").
            path = match.rstrip("/.")
            if path and _is_contained(path):
                seen.setdefault(path, None)
    return list(seen)


def _is_contained(path: str) -> bool:
    """Whether ``path`` is an absolute path that still sits under the root it names.

    ``posixpath.normpath`` resolves ``..`` textually, which is what is wanted here: the check
    is about the path the worker named, not about symlinks in the container (``get_archive``
    resolves those itself, and the extraction side uses tar's ``data`` filter).
    """
    normalised = posixpath.normpath(path)
    return normalised == path and bool(_PATH_RE.fullmatch(normalised))


def _save_output(container: Any, destination: Path, paths: list[str]) -> None:
    """Copy the worker's output out of the container, best effort, one path at a time."""
    for path in paths:
        try:
            archive, _ = container.get_archive(path)
            data = b"".join(archive)
        except (errors.APIError, OSError):
            continue
        try:
            with tarfile.open(fileobj=io.BytesIO(data)) as source:
                destination.mkdir(parents=True, exist_ok=True)
                source.extractall(destination, filter="data")
        except (tarfile.TarError, OSError):
            continue


def _write_up(destination: Path) -> str:
    """The worker's own report, if it wrote one, capped so the PDF stays reasonable.

    The worker names its report whatever it likes (report.md, juice_findings.md, …), so
    pick the most report-like markdown: a hinted name first, then the largest .md file.
    """
    if not destination.is_dir():
        return ""
    markdown = [
        path for path in destination.rglob("*") if path.is_file() and path.suffix.lower() == ".md"
    ]
    if not markdown:
        return ""

    def rank(path: Path) -> tuple[int, int]:
        hinted = any(hint in path.name.lower() for hint in _REPORT_HINTS)
        return (1 if hinted else 0, path.stat().st_size)

    for report in sorted(markdown, key=rank, reverse=True):
        text = report.read_text(encoding="utf-8", errors="replace").strip()
        if text:
            return text[:WRITE_UP_LIMIT]
    return ""


def _renamed(archive: bytes, name: str) -> bytes:
    """Repack a one-file tar archive under another file name."""
    with tarfile.open(fileobj=io.BytesIO(archive)) as source:
        member = source.extractfile(source.getmembers()[0])
        content = member.read() if member else b""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as target:
        info = tarfile.TarInfo(name)
        info.size, info.mode = len(content), 0o644
        target.addfile(info, io.BytesIO(content))
    return output.getvalue()
