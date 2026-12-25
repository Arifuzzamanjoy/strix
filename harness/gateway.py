"""The only way out of the sandbox.

Runs in its own container, standard library only. It accepts requests for the
approved hosts, applies the request rules, and forwards them. Every decision is
one JSON line on stdout.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import posixpath
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote


READ_ONLY = {"GET", "HEAD", "OPTIONS"}
HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "expect",
    "host",
}
OVERRIDE_HEADERS = {"x-http-method-override", "x-http-method", "x-method-override"}
MAX_BODY = 20 * 1024 * 1024
TIMEOUT = 30
LLM_PATH = "/api/v1/chat/completions"
LLM_TIMEOUT = 600


class BlockedError(Exception):
    """The request breaks a rule and must not be forwarded."""


def log(**entry: Any) -> None:
    sys.stdout.write(json.dumps({"time": round(time.time(), 3), **entry}) + "\n")
    sys.stdout.flush()


def clean_path(raw: str) -> str:
    """Decode and normalize a path the way a lenient server might."""
    path = raw.split("?", 1)[0].split("#", 1)[0]
    for _ in range(3):
        path = unquote(path)
    path = re.sub(r"/+", "/", path.replace("\\", "/"))
    path = "/".join(part.split(";", 1)[0] for part in path.split("/"))
    return posixpath.normpath(path).lower()


def path_excluded(raw: str, excluded: list[str]) -> bool:
    path = clean_path(raw)
    prefixes = [clean_path(item) for item in excluded]
    return any(path == prefix or path.startswith(prefix.rstrip("/") + "/") for prefix in prefixes)


class Rules:
    """Request rules and counters shared by all connections."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.forwarded = 0
        self.llm_cost = 0.0
        self._next_slot = 0.0
        self._lock = threading.Lock()

    def check(self, method: str, path: str, host: str, port: int) -> dict[str, Any]:
        if time.time() >= self.config["deadline"]:
            raise BlockedError("time is up")
        for target in self.config["targets"]:
            if target["host"] == host and target["port"] == port:
                break
        else:
            raise BlockedError("host not in scope")
        if not path.startswith("/") and not (method == "OPTIONS" and path == "*"):
            raise BlockedError("bad request target")
        if self.config["read_only"] and method not in READ_ONLY:
            raise BlockedError("method not allowed in non-invasive mode")
        if path_excluded(path, self.config["exclude_paths"]):
            raise BlockedError("path excluded")
        return dict(target)

    def take_slot(self) -> None:
        """Count the request, then wait for its turn under the rate limit."""
        with self._lock:
            if self.forwarded >= self.config["max_requests"]:
                raise BlockedError("request cap reached")
            self.forwarded += 1
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + 1 / self.config["requests_per_second"]
        time.sleep(slot - now)
        if time.time() >= self.config["deadline"]:
            raise BlockedError("time is up")

    def check_llm(self, method: str, path: str) -> None:
        if method != "POST" or path != LLM_PATH:
            raise BlockedError("only chat completions are allowed")
        if self.llm_cost >= self.config["llm"]["max_budget_usd"]:
            raise BlockedError("model budget reached")

    def add_llm_cost(self, tail: bytes) -> float | None:
        """Bill this response against the run's model budget, returning what it cost.

        The cost is returned so the request's log line can carry it. The provider charges per
        call and reports it here immediately, while its account-wide usage meter lags behind by
        longer than a short run takes — so a run that reads its spend from that meter can report
        nothing at all for a cell that really did spend. These figures are the same money,
        counted where it is actually known.
        """
        costs = re.findall(rb'"cost"\s*:\s*([0-9.]+(?:[eE][-+]?[0-9]+)?)', tail)
        if not costs:
            return None
        cost = float(costs[-1])
        with self._lock:
            self.llm_cost += cost
        return cost


def resolve(host: str, port: int, *, allow_private: bool) -> str:
    """Resolve once and refuse names that point back into private networks."""
    addresses = [str(i[4][0]) for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not allow_private:
        addresses = [a for a in addresses if ipaddress.ip_address(a).is_global]
    if not addresses:
        raise BlockedError("name resolves to a private address")
    return sorted(addresses, key=lambda a: ":" in a)[0]


def connect(target: dict[str, Any], timeout: float) -> http.client.HTTPConnection:
    upstream = target.get("upstream")
    host, port = target["host"], target["port"]
    scheme = target["scheme"]
    if upstream:
        host, _, raw_port = upstream.partition(":")
        port, scheme = int(raw_port or 80), "http"
    # The runner looks targets up beforehand: in here their names point at this gateway.
    address = resolve(target.get("address") or host, port, allow_private=bool(upstream))
    connection = http.client.HTTPConnection(address, port, timeout=timeout)
    connection.connect()
    if scheme == "https":
        context = ssl.create_default_context()
        connection.sock = context.wrap_socket(connection.sock, server_hostname=host)
    return connection


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Listener
    timeout = TIMEOUT
    started = False
    # What this one response cost, once the relay has read it; None until then and for a
    # target request. Kept per handler instance, which serves a single request.
    _cost: float | None = None

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Silence the default access log."""

    def handle_any(self) -> None:
        self.close_connection = True
        rules, port = self.server.rules, self.server.server_port
        host = re.sub(r":\d+$", "", self.headers.get("Host", "")).rstrip(".").lower()
        entry: dict[str, Any] = {
            "kind": "llm" if self.server.llm else "target",
            "method": self.command,
            "host": host,
            "port": port,
            "path": self.path[:500],
        }
        try:
            if self.server.llm:
                rules.check_llm(self.command, self.path)
                target = {"host": "openrouter.ai", "port": 443, "scheme": "https"}
                target |= rules.config["llm"].get("connect") or {}
            else:
                target = rules.check(self.command, self.path, host, port)
            body = self._body(allowed=self.server.llm or not rules.config["read_only"])
            if not self.server.llm:
                rules.take_slot()
            entry["status"], entry["bytes"] = self._forward(target, body)
            if self._cost is not None:
                entry["cost"] = self._cost
            log(event="forwarded", **entry)
        except BlockedError as exc:
            log(event="blocked", reason=str(exc), **entry)
            self._refuse(403, str(exc))
        except (OSError, ValueError, http.client.HTTPException) as exc:
            log(event="failed", reason=f"{type(exc).__name__}: {exc}"[:300], **entry)
            self._refuse(502, f"upstream failed: {type(exc).__name__}")

    do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any  # noqa: N815
    do_TRACE = do_PROPFIND = do_MKCOL = do_COPY = do_MOVE = handle_any  # noqa: N815

    def _refuse(self, status: int, reason: str) -> None:
        if self.started:
            return
        body = f"gateway: {reason}\n".encode()
        try:
            self.send_response_only(status)
            self.send_header("X-Gateway", "refused")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            return

    def _body(self, *, allowed: bool) -> bytes:
        body = self._read_body()
        if body and not allowed:
            raise BlockedError("request body not allowed in non-invasive mode")
        return body

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            if self.headers.get("Content-Length"):
                raise BlockedError("ambiguous body length")
            return self._chunked()
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= MAX_BODY:
            raise BlockedError("body too large")
        return self.rfile.read(length)

    def _chunked(self) -> bytes:
        body = b""
        while size := int(self.rfile.readline(100).split(b";")[0], 16):
            if size < 0 or len(body) + size > MAX_BODY:
                raise BlockedError("body too large")
            body += self.rfile.read(size)
            self.rfile.readline(10)
        return body

    def _forward(self, target: dict[str, Any], body: bytes) -> tuple[int, int]:
        rules = self.server.rules
        connection = connect(target, LLM_TIMEOUT if self.server.llm else TIMEOUT)
        try:
            connection.putrequest(
                self.command, self.path, skip_host=True, skip_accept_encoding=True
            )
            default = 443 if target["scheme"] == "https" else 80
            suffix = "" if target["port"] == default else f":{target['port']}"
            connection.putheader("Host", target["host"] + suffix)
            dropped = HOP_HEADERS | OVERRIDE_HEADERS
            if self.server.llm:
                dropped = dropped | {"authorization", "accept-encoding"}
                connection.putheader("Authorization", f"Bearer {rules.config['llm']['key']}")
            else:
                connection.putheader("X-Assessment-Id", rules.config["run_id"])
            for name, value in self.headers.items():
                if name.lower() not in dropped:
                    connection.putheader(name, value)
            if body:
                connection.putheader("Content-Length", str(len(body)))
            connection.putheader("Connection", "close")
            connection.endheaders(body or None)
            return self._relay(connection.getresponse())
        finally:
            connection.close()

    def _relay(self, response: http.client.HTTPResponse) -> tuple[int, int]:
        self.started = True
        self.send_response_only(response.status, response.reason)
        for name, value in response.getheaders():
            if name.lower() not in HOP_HEADERS:
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        sent, tail = 0, b""
        while sent < MAX_BODY and (chunk := response.read1(65536)):
            self.wfile.write(chunk)
            sent += len(chunk)
            tail = (tail + chunk)[-65536:]
        if self.server.llm:
            self._cost = self.server.rules.add_llm_cost(tail)
        return response.status, sent


class Listener(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(
        self, port: int, rules: Rules, tls: ssl.SSLContext | None = None, *, llm: bool = False
    ) -> None:
        self.rules, self.tls, self.llm = rules, tls, llm
        super().__init__(("0.0.0.0", port), Handler)

    def finish_request(self, request: Any, client_address: Any) -> None:
        # Runs on the connection's own thread, so a slow handshake blocks nobody.
        if self.tls:
            request.settimeout(TIMEOUT)
            try:
                request = self.tls.wrap_socket(request, server_side=True)
            except OSError:
                return
        super().finish_request(request, client_address)

    def handle_error(self, request: Any, client_address: Any) -> None:  # noqa: ARG002
        log(event="error", reason=str(sys.exc_info()[1])[:300])


def tls_context(hosts: list[str]) -> ssl.SSLContext:
    """A certificate for the approved hosts, signed by the CA the sandbox trusts."""
    folder = Path(tempfile.mkdtemp())
    key, cert = folder / "key.pem", folder / "cert.pem"
    names = ",".join(f"DNS:{host}" for host in hosts)
    subprocess.run(  # noqa: S603
        [
            *("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"),
            *("-nodes", "-keyout", str(key), "-out", str(cert), "-days", "7"),
            *("-subj", "/CN=gateway", "-addext", f"subjectAltName={names}"),
            *("-addext", "basicConstraints=critical,CA:FALSE"),
            *("-CA", "/app/certs/ca.crt", "-CAkey", "/app/certs/ca.key"),
        ],
        check=True,
        capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


def relay_tcp(port: int, host: str) -> None:
    """Let the host reach the proxy API inside the sandbox."""

    def pump(source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            source.close()
            sink.close()

    def serve(client: socket.socket) -> None:
        try:
            inner = socket.create_connection((host, port), timeout=10)
        except OSError:
            client.close()
            return
        inner.settimeout(None)
        with client, inner:
            back = threading.Thread(target=pump, args=(inner, client), daemon=True)
            back.start()
            pump(client, inner)
            back.join()

    with socket.create_server(("0.0.0.0", port)) as server:
        while True:
            client, _ = server.accept()
            threading.Thread(target=serve, args=(client,), daemon=True).start()


def main() -> None:
    config = json.loads(os.environ.pop("GATEWAY_CONFIG"))
    rules = Rules(config)
    ports = {(t["port"], t["scheme"]) for t in config["targets"]}
    for port, scheme in sorted(ports):
        hosts = [t["host"] for t in config["targets"] if t["port"] == port]
        tls = tls_context(hosts) if scheme == "https" else None
        listener = Listener(port, rules, tls)
        threading.Thread(target=listener.serve_forever, daemon=True).start()
    if config.get("llm"):
        listener = Listener(config["llm"]["port"], rules, llm=True)
        threading.Thread(target=listener.serve_forever, daemon=True).start()
    if config.get("relay"):
        relay = (config["relay"]["port"], config["relay"]["host"])
        threading.Thread(target=relay_tcp, args=relay, daemon=True).start()
    log(event="ready")
    # Second, independent time stop: holds even if the runner was killed.
    time.sleep(max(0, config["deadline"] - time.time()))
    log(event="deadline")
    os._exit(0)


if __name__ == "__main__":
    main()
