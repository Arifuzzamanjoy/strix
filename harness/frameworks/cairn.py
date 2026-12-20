"""Cairn adapter (https://github.com/oritera/Cairn, AGPL-3.0, not bundled here).

Cairn keeps a graph of facts. Its server and dispatcher run on the host, and its
agents run in one container per project. That container is created here first, on
the fenced network and with limits; the dispatcher then reuses it.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import tarfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests
import yaml
from docker import errors

from harness.fence import IMAGE, LABEL, LLM_HOST, LLM_PORT
from harness.frameworks.base import Framework, Outcome
from strix.runtime.docker_connection import connect_docker


if TYPE_CHECKING:
    import subprocess

    from harness.frameworks.base import RunContext


CAIRN_IMAGE = "ghcr.io/oritera/cairn-worker-container:latest"
CONTAINER_PREFIX = "cairn-dispatch-"
CA_PATH = "/tmp/gateway-ca.crt"  # noqa: S108


class Cairn(Framework):
    name = "cairn"
    needs_llm_route = True

    def __init__(self) -> None:
        super().__init__()
        root = Path(__file__).resolve().parents[2]
        self._source = Path(os.environ.get("CAIRN_DIR", root / ".cairn")).resolve()
        self._image = os.environ.get("CAIRN_IMAGE", CAIRN_IMAGE)
        self._mock = os.environ.get("CAIRN_MOCK") == "1"
        self._dispatcher: subprocess.Popen[bytes] | None = None
        self._api = ""
        self._project: dict[str, Any] = {}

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
            mem_limit=run.scope.memory,
            nano_cpus=int(run.scope.cpus * 1e9),
            pids_limit=run.scope.pids,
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
        if (code := self._dispatcher.poll()) is not None:
            return code or 1
        self._refresh()
        return 0 if self._project["project"]["status"] == "completed" else None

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

    def collect(self, run: RunContext) -> Outcome:
        if not self._project:
            return Outcome(note="Cairn created no project.")
        (run.run_dir / "cairn-project.json").write_text(
            json.dumps(self._project, indent=2), encoding="utf-8"
        )
        facts = [f for f in self._project["facts"] if f["id"] not in ("origin", "goal")]
        listed = "\n".join(f"- {fact['id']}: {fact['description']}" for fact in facts)
        return Outcome(
            summary={"technical_analysis": listed} if facts else {},
            note=f"Cairn recorded {len(facts)} facts. It does not rate severity, so a person must.",
        )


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
