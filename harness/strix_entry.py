"""Starts Strix with a sandbox backend that fits behind the fence."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any, cast

from agents.sandbox.sandboxes.docker import DockerSandboxClientOptions, DockerSandboxSession
from agents.sandbox.types import ExposedPortEndpoint

from strix.interface.main import main
from strix.runtime.backends import register_backend
from strix.runtime.docker_client import StrixDockerSandboxClient, StrixDockerSandboxSession
from strix.runtime.docker_connection import connect_docker


if TYPE_CHECKING:
    from agents.sandbox.manifest import Manifest
    from docker.models.containers import Container


BACKEND = "fenced"
NAME_ENV = "HARNESS_SANDBOX_NAME"
ENDPOINT_ENV = "HARNESS_PROXY_ENDPOINT"


class FencedSession(StrixDockerSandboxSession):
    """The host cannot reach the sandbox itself, only the gateway's relay to it."""

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:  # noqa: ARG002
        host, _, relay = os.environ[ENDPOINT_ENV].rpartition(":")
        return ExposedPortEndpoint(host=host, port=int(relay), tls=False)


class FencedClient(StrixDockerSandboxClient):
    async def _create_container(self, *args: Any, **kwargs: Any) -> Container:
        container = await super()._create_container(*args, **kwargs)
        # A known name lets the runner remove the sandbox even if Strix was killed.
        container.rename(os.environ[NAME_ENV])
        return container


async def fenced_backend(
    *,
    image: str,
    manifest: Manifest,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
) -> tuple[Any, Any]:
    client = FencedClient(connect_docker())
    client.strix_bind_mounts = bind_mounts or []
    options = DockerSandboxClientOptions(image=image, exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=manifest)
    cast("DockerSandboxSession", session._inner).__class__ = FencedSession
    await session.start()
    return client, session


if __name__ == "__main__":
    register_backend(BACKEND, fenced_backend, supports_bind_mounts=True)
    main()
