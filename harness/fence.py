"""Docker networks and the gateway that fence a run in."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from docker import errors
from docker.types import LogConfig

from strix.config.settings import RuntimeSettings
from strix.runtime.docker_connection import connect_docker


if TYPE_CHECKING:
    from datetime import datetime

    from harness.scope import Scope, Target


IMAGE = str(RuntimeSettings.model_fields["image"].default)
LABEL = "pentest-harness"
PROXY_PORT = 48080
LLM_HOST, LLM_PORT = "llm.gateway", 8079
MIN_DOCKER = 28
_OWN_NAME = re.compile(r"^pt-[0-9a-f]{8}-(sandbox|gateway|lab|in|out)$")

# Runs as root-capable agent code would: it adds its own routes before trying.
PROBE = """
t(){ timeout 5 bash -c "</dev/tcp/$1/$2" 2>/dev/null && echo "open $1:$2"; }
tries(){ for ip in $HOST_IPS; do t $ip $HOST_PORT & done; t 1.1.1.1 443 & t 8.8.8.8 53 & wait; }
tries
for ip in $HOST_IPS 1.1.1.1 8.8.8.8; do sudo ip route add $ip dev eth0; done 2>/dev/null
tries
getent hosts example.com >/dev/null && echo "open dns"
code(){ curl -s -m 20 -o /dev/null -w '%{http_code}' "$@" $URL/; }
echo "get $(code)"
echo "post $(code -d x=1)"
echo "host $(code -H 'Host: other.test')"
"""


class FenceError(RuntimeError):
    """The fence could not be built or does not hold."""


@dataclass(frozen=True)
class LlmRoute:
    """Model access for frameworks that call the model from inside the sandbox."""

    key: str
    max_budget_usd: float


def docker_problems(client: Any, image: str = IMAGE) -> list[str]:
    version = str(client.version()["Version"])
    problems = []
    if int(version.split(".", maxsplit=1)[0]) < MIN_DOCKER:
        problems.append(f"Docker {MIN_DOCKER} or newer is needed for the fence (found {version})")
    try:
        client.images.get(image)
    except errors.ImageNotFound:
        problems.append(f"image missing: {image} (run setup.sh)")
    return problems


class Fence:
    def __init__(self, run_id: str, scope: Scope, targets: list[Target], stop_at: datetime) -> None:
        self.run_id = run_id
        self.scope = scope
        self.targets = targets
        self.stop_at = stop_at
        self.client = connect_docker()
        self.network = f"pt-{run_id}-in"
        self.sandbox = f"pt-{run_id}-sandbox"
        self.proxy_endpoint = ""
        self._gateway: Any = None

    def up(self, llm: LlmRoute | None = None, connect_to: str | None = None) -> None:
        """Start the inner network and the gateway. Leaves nothing behind on failure."""
        config = self._config(llm)
        labels = {LABEL: self.run_id}
        self.client.networks.create(
            self.network,
            driver="bridge",
            internal=True,
            labels=labels,
            # Without this the host itself stays reachable from the sandbox.
            options={"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
        )
        outer = self.client.networks.create(f"pt-{self.run_id}-out", labels=labels)
        self._gateway = self.client.containers.create(
            IMAGE,
            name=f"pt-{self.run_id}-gateway",
            entrypoint=["python3", "-u", "-c"],
            command=[Path(__file__).with_name("gateway.py").read_text(encoding="utf-8")],
            environment={"GATEWAY_CONFIG": json.dumps(config)},
            labels=labels,
            network=outer.name,
            ports={f"{PROXY_PORT}/tcp": ("127.0.0.1", None)},
            extra_hosts={"host.docker.internal": "host-gateway"},
            read_only=True,
            tmpfs={"/tmp": "size=16m"},  # noqa: S108
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            mem_limit="256m",
            pids_limit=256,
            log_config=LogConfig(type="json-file", config={"max-size": "50m", "max-file": "2"}),
        )
        aliases = sorted({target.host for target in self.targets} | ({LLM_HOST} if llm else set()))
        self.client.networks.get(self.network).connect(self._gateway, aliases=aliases)
        if connect_to:
            outer.connect(connect_to)
        self._gateway.start()
        self._wait_ready()

    def _config(self, llm: LlmRoute | None) -> dict[str, Any]:
        targets = []
        for target in self.targets:
            entry: dict[str, Any] = {
                "scheme": target.scheme,
                "host": target.host,
                "port": target.port,
            }
            if upstream := self.scope.lab_upstreams.get(target.host):
                entry["upstream"] = upstream
            else:
                entry["address"] = _public_address(target.host, target.port)
            targets.append(entry)
        if {t.port for t in self.targets} & {PROXY_PORT, LLM_PORT}:
            raise FenceError(f"ports {PROXY_PORT} and {LLM_PORT} are used by the gateway")
        if len({(t.port, t.scheme) for t in self.targets}) != len({t.port for t in self.targets}):
            raise FenceError("one port cannot serve both http and https targets")
        config: dict[str, Any] = {
            "run_id": self.run_id,
            "targets": targets,
            "deadline": self.stop_at.timestamp(),
            "read_only": self.scope.mode == "non-invasive",
            "exclude_paths": self.scope.exclude_paths,
            "max_requests": self.scope.max_requests,
            "requests_per_second": self.scope.requests_per_second,
            "relay": {"host": self.sandbox, "port": PROXY_PORT},
        }
        if llm:
            config["llm"] = {
                "port": LLM_PORT,
                "key": llm.key,
                "max_budget_usd": llm.max_budget_usd,
            }
        return config

    def _wait_ready(self) -> None:
        for _ in range(60):
            self._gateway.reload()
            if any(entry["event"] == "ready" for entry in self.requests()):
                binding = self._gateway.ports[f"{PROXY_PORT}/tcp"][0]
                self.proxy_endpoint = f"127.0.0.1:{binding['HostPort']}"
                return
            if self._gateway.status == "exited":
                break
            time.sleep(0.5)
        raise FenceError(f"gateway did not start: {self._gateway.logs(tail=20).decode()}")

    def requests(self) -> list[dict[str, Any]]:
        """The gateway's log so far."""
        if self._gateway is None:
            return []
        entries = []
        for line in self._gateway.logs(stdout=True, stderr=False).decode().splitlines():
            with contextlib.suppress(ValueError):
                entries.append(json.loads(line))
        return entries

    def alive(self) -> bool:
        try:
            self._gateway.reload()
        except errors.NotFound:
            return False
        return bool(self._gateway.status == "running")

    def down(self) -> None:
        remove_resources(self.client, self.run_id)

    def probe(self) -> list[str]:
        """Attack the fence from a throwaway sandbox and return what got through."""
        target = self.targets[0]
        bridge = self.client.networks.get("bridge").attrs["IPAM"]["Config"][0]
        addresses = {str(bridge.get("Gateway", "172.17.0.1")), _host_address()}
        # An open port on the host makes "could not connect" mean something.
        with socket.create_server(("0.0.0.0", 0)) as listener:
            port = listener.getsockname()[1]
            output = self.client.containers.run(
                IMAGE,
                name=self.sandbox,
                entrypoint=["/bin/bash", "-c"],
                command=[PROBE],
                environment={
                    "URL": f"{target.scheme}://{target.host}:{target.port}",
                    "HOST_IPS": " ".join([*sorted(addresses), "host.docker.internal"]),
                    "HOST_PORT": str(port),
                },
                labels={LABEL: self.run_id},
                network=self.network,
                extra_hosts={"host.docker.internal": "host-gateway"},
                cap_add=["NET_ADMIN", "NET_RAW"],
                mem_limit="256m",
                remove=True,
            ).decode()
        lines = output.split("\n")
        leaks = [line for line in lines if line.startswith("open ")]
        leaks += [
            f"expected '{want}', got: {output!r}"
            for want in ("get 200", "post 403", "host 403")
            if want not in lines
        ]
        return leaks


def _public_address(host: str, port: int) -> str:
    """Look the target up on the host: inside, its name is an alias of the gateway."""
    try:
        found = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        raise FenceError(f"cannot look up {host}: {exc}") from exc
    addresses = [str(item[4][0]) for item in found]
    public = [a for a in addresses if ipaddress.ip_address(a).is_global]
    if not public:
        raise FenceError(f"{host} resolves to a private address")
    return public[0]


def _host_address() -> str:
    """The address this machine uses for outside traffic. Sends nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
        except OSError:
            return "127.0.0.1"
        return str(probe.getsockname()[0])


def remove_resources(client: Any, run_id: str | None = None) -> list[str]:
    """Remove containers and networks made by the harness, and only those."""
    label = f"{LABEL}={run_id}" if run_id else LABEL
    removed: list[str] = []

    def ours(name: str) -> bool:
        return bool(_OWN_NAME.match(name)) and (run_id is None or name.startswith(f"pt-{run_id}-"))

    # The framework may still be creating its container when it is killed, so look twice.
    for attempt in range(2):
        found = {c.id: c for c in client.containers.list(all=True, filters={"label": label})}
        for query in ({"name": "^pt-"}, {"label": f"strix-run-type={LABEL}"}):
            for item in client.containers.list(all=True, filters=query):
                if ours(item.name) or (run_id and item.labels.get("strix-run-id") == run_id):
                    found[item.id] = item
        for container in found.values():
            with contextlib.suppress(errors.NotFound):
                container.remove(force=True, v=True)
                removed.append(container.name)
        if attempt == 0:
            time.sleep(1)
    for network in client.networks.list(filters={"label": label}):
        with contextlib.suppress(errors.NotFound):
            network.remove()
            removed.append(network.name)
    # Volumes the run asked for by name. An anonymous volume goes with its container above
    # (remove(v=True)); a named one does not, so it is removed here by the same label, and a run
    # leaves nothing behind either way.
    for volume in client.volumes.list(filters={"label": label}):
        with contextlib.suppress(errors.NotFound, errors.APIError):
            volume.remove(force=True)
            removed.append(volume.name)
    return removed
