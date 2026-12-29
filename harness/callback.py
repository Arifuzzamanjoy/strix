"""Harness-controlled out-of-band (OAST) callback collaborator.

Some bugs leave no trace in the response the agent gets back: a blind SSRF, a stored or blind
XSS that fires in someone else's page, an SQL injection whose only effect is a database lookup,
a command injection with no output. The only honest proof is out-of-band: the agent plants a
unique token in a payload, and if the target (or a victim rendering the stored payload) phones
home to a host the harness controls, the hit is the proof, not the agent's say-so.

This is the self-hosted collaborator pattern of PortSwigger's Burp Collaborator and
ProjectDiscovery's interactsh: mint a unique token per payload, record every inbound interaction,
and correlate a hit back to the exact token. It is self-hosted on the fenced network so no
interaction, source address or timestamp ever leaves the lab, which is the privacy reason the
interactsh docs give for self-hosting rather than using a shared public server.

Pure standard library, so it runs on the host beside the harness and never enters the agent
image. The agent reaches it over plain HTTP and never imports this module: the server is the
ground truth, the way the target's own challenge record is for the catalog, so a hit cannot be
faked from inside the agent. See ``containers/dspy-agent/runner.py`` for the agent-side tool and
``DSPY_OOB.md`` for how it fits the budget and the parity story.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Self, cast
from urllib.parse import parse_qs, urlsplit


# The agent polls for its token under this reserved prefix; a request here is a read of the
# registry, never recorded as a callback, so the agent's own polling cannot look like a hit.
POLL_PREFIX = "/__poll/"


@dataclass(frozen=True)
class Interaction:
    """One recorded phone-home: which token it carried, and how it arrived."""

    token: str
    method: str
    path: str
    at: float
    client: str
    user_agent: str
    host: str


def _token_of(path_segment: str, query: dict[str, list[str]], host: str) -> str:
    """Find the correlation token in an inbound request.

    Checked in the order a payload can carry it: the first path segment (``/<token>`` from an
    SSRF or RCE callback URL), then a ``?t=`` query value, then the left-most label of the Host
    header (the ``<token>.collab`` shape a DNS-style payload uses). A bare IP host or a host with
    no sub-label carries no token, so it is not mistaken for one.
    """
    if path_segment:
        return path_segment
    query_token = query.get("t")
    if query_token and query_token[0]:
        return query_token[0]
    hostname = host.split(":", 1)[0]
    if "." in hostname:
        label = hostname.split(".", 1)[0]
        if label and not label.isdigit():
            return label
    return ""


class _CallbackHTTPServer(ThreadingHTTPServer):
    """A threading HTTP server that keeps a token-keyed registry of what it was hit with."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(address, handler)
        self._registry: dict[str, list[Interaction]] = {}
        self._lock = threading.Lock()

    def record(self, interaction: Interaction) -> None:
        with self._lock:
            self._registry.setdefault(interaction.token, []).append(interaction)

    def hits_for(self, token: str) -> list[Interaction]:
        with self._lock:
            return list(self._registry.get(token, []))


class _Handler(BaseHTTPRequestHandler):
    """Records every request as a callback, except a read under :data:`POLL_PREFIX`."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_args: object) -> None:  # the collaborator is quiet by design
        return

    def _server(self) -> _CallbackHTTPServer:
        return cast("_CallbackHTTPServer", self.server)

    def _reply(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self) -> None:
        parts = urlsplit(self.path)
        if parts.path.startswith(POLL_PREFIX):
            token = parts.path[len(POLL_PREFIX) :]
            hits = self._server().hits_for(token)
            payload = {"token": token, "count": len(hits), "hits": [asdict(h) for h in hits]}
            self._reply(200, json.dumps(payload).encode(), "application/json")
            return
        stripped = parts.path.strip("/")
        segment = stripped.split("/")[0] if stripped else ""
        token = _token_of(segment, parse_qs(parts.query), self.headers.get("Host", ""))
        if token:
            self._server().record(
                Interaction(
                    token=token,
                    method=self.command,
                    path=self.path,
                    at=time.time(),
                    client=self.client_address[0] if self.client_address else "",
                    user_agent=self.headers.get("User-Agent", ""),
                    host=self.headers.get("Host", ""),
                )
            )
        self._reply(200, b"ok", "text/plain")

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()

    def do_OPTIONS(self) -> None:
        self._handle()


class CallbackServer:
    """A self-hosted out-of-band collaborator the harness starts beside a live-fire run.

    Bind it on the fenced network, hand the agent its base URL as ``CALLBACK_BASE``, and the
    agent mints ``<base>/<token>`` URLs to plant and polls ``<base>/__poll/<token>`` to confirm.
    Use it as a context manager in a test, or :meth:`start`/:meth:`stop` around a run.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._httpd = _CallbackHTTPServer((host, port), _Handler)
        self.port = int(self._httpd.server_address[1])
        # What the agent should dial. A wildcard or empty bind is not a dialable address, so the
        # display falls back to loopback; a real deployment overrides CALLBACK_BASE with the name
        # the target and agent can actually resolve on the fenced network.
        wildcard = {"0.0.0.0", "::", ""}
        display = host if host not in wildcard else "127.0.0.1"
        self.host = display
        self.base_url = f"http://{display}:{self.port}"
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Serve in a background daemon thread, so a test or a run keeps control."""
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def serve_forever(self) -> None:
        """Serve in the foreground until interrupted (the command-line entry point)."""
        self._httpd.serve_forever()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    @staticmethod
    def token() -> str:
        """A fresh correlation token, short enough to sit in a URL and unique per payload."""
        return uuid.uuid4().hex[:16]

    def url(self, token: str, path: str = "") -> str:
        """The collaborator URL to plant for ``token`` (an optional trailing ``path`` tag)."""
        return f"{self.base_url}/{token}{path}"

    def hits(self, token: str) -> list[Interaction]:
        return self._httpd.hits_for(token)

    def wait(self, token: str, timeout: float = 5.0, interval: float = 0.05) -> bool:
        """Block until ``token`` has been hit at least once, or ``timeout`` passes."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._httpd.hits_for(token):
                return True
            time.sleep(interval)
        return bool(self._httpd.hits_for(token))

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main(argv: list[str] | None = None) -> int:
    """Stand up the collaborator from the command line for a live-fire run."""
    parser = argparse.ArgumentParser(description="Out-of-band (OAST) callback collaborator.")
    parser.add_argument("--host", default="127.0.0.1", help="interface to bind (default loopback)")
    parser.add_argument("--port", type=int, default=0, help="port to bind (0 picks a free one)")
    args = parser.parse_args(argv)
    server = CallbackServer(host=args.host, port=args.port)
    sys.stdout.write(
        f"callback collaborator on {server.base_url} ; poll {server.base_url}{POLL_PREFIX}<token>\n"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
