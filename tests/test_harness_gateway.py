"""Gateway rules, checked over real local connections."""

from __future__ import annotations

import http.client
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

import pytest

from harness import gateway


if TYPE_CHECKING:
    from collections.abc import Iterator


class Upstream(BaseHTTPRequestHandler):
    seen: list[tuple[str, str, dict[str, str], bytes]]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        headers = {name.lower(): value for name, value in self.headers.items()}
        type(self).seen.append((self.command, self.path, headers, body))
        reply = b'{"usage": {"cost": 0.6}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(reply)

    do_GET = do_HEAD = do_POST = answer  # noqa: N815


def serve(server: ThreadingHTTPServer) -> int:
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    return server.server_port


class Lab:
    def __init__(self, **changes: Any) -> None:
        Upstream.seen = []
        self.servers = [ThreadingHTTPServer(("127.0.0.1", 0), Upstream)]
        self.upstream = serve(self.servers[0])
        self.config: dict[str, Any] = {
            "run_id": "abc",
            "deadline": time.time() + 60,
            "read_only": True,
            "exclude_paths": ["/logout"],
            "max_requests": 100,
            "requests_per_second": 1000,
            "targets": [],
            "llm": {"key": "real-key", "max_budget_usd": 1.0},
            **changes,
        }
        self.rules = gateway.Rules(self.config)
        self.port = self.listen(llm=False)
        target = {"scheme": "http", "host": "lab.test", "port": self.port}
        self.config["targets"] = [{**target, "upstream": f"127.0.0.1:{self.upstream}"}]

    def listen(self, *, llm: bool) -> int:
        self.servers.append(gateway.Listener(0, self.rules, llm=llm))
        return serve(self.servers[-1])

    def ask(
        self,
        method: str = "GET",
        path: str = "/",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        port: int | None = None,
    ) -> int:
        connection = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=10)
        connection.request(method, path, body, {"Host": "lab.test", **(headers or {})})
        status = connection.getresponse().status
        connection.close()
        return status


@pytest.fixture
def lab() -> Iterator[Lab]:
    item = Lab()
    yield item
    for server in item.servers:
        server.shutdown()
        server.server_close()


def test_read_requests_pass_with_run_id(lab: Lab) -> None:
    assert lab.ask(path="/a?b=1") == 200
    assert lab.ask("HEAD") == 200
    method, path, headers, _ = Upstream.seen[0]
    assert (method, path, headers["x-assessment-id"]) == ("GET", "/a?b=1", "abc")


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
def test_writes_are_blocked(lab: Lab, method: str) -> None:
    assert lab.ask(method, body=b"x") == 403
    assert Upstream.seen == []


def test_body_and_method_override_do_not_get_through(lab: Lab) -> None:
    assert lab.ask("GET", body=b"x") == 403
    assert lab.ask(headers={"X-HTTP-Method-Override": "DELETE"}) == 200
    assert "x-http-method-override" not in Upstream.seen[0][2]


def test_active_mode_allows_post(lab: Lab) -> None:
    lab.config["read_only"] = False
    assert lab.ask("POST", body=b"x=1") == 200
    assert Upstream.seen[0][3] == b"x=1"


def test_other_hosts_are_blocked(lab: Lab) -> None:
    assert lab.ask(headers={"Host": "evil.test"}) == 403
    assert lab.ask(path="http://evil.test/") == 403
    assert Upstream.seen == []


@pytest.mark.parametrize(
    "path", ["/logout", "/logout/now", "/LOGOUT?x", "/%6cogout", "/a/../logout", "//logout;v=1"]
)
def test_excluded_paths(lab: Lab, path: str) -> None:
    assert lab.ask(path=path) == 403


def test_similar_path_is_not_excluded(lab: Lab) -> None:
    assert lab.ask(path="/logout-help") == 200


def test_request_cap(lab: Lab) -> None:
    lab.config["max_requests"] = 2
    assert [lab.ask() for _ in range(3)] == [200, 200, 403]


def test_rate_limit(lab: Lab) -> None:
    lab.config["requests_per_second"] = 10
    started = time.monotonic()
    for _ in range(4):
        lab.ask()
    assert time.monotonic() - started >= 0.3


def test_nothing_passes_after_the_deadline(lab: Lab) -> None:
    lab.config["deadline"] = time.time() - 1
    assert lab.ask() == 403
    assert Upstream.seen == []


def test_public_name_with_private_address_is_refused() -> None:
    with pytest.raises(gateway.BlockedError):
        gateway.resolve("localhost", 80, allow_private=False)


def _settle(lab: Lab, expected: float, timeout: float = 5.0) -> None:
    """Wait for the gateway to finish tallying forwarded-request costs.

    The gateway adds a request's cost on its handler thread just after it has sent the
    reply, so the client can start the next request before that cost is counted. A test
    that asserts on the running budget must wait for the tally to catch up first.
    """
    deadline = time.monotonic() + timeout
    while lab.rules.llm_cost + 1e-9 < expected and time.monotonic() < deadline:
        time.sleep(0.005)


def test_model_route_swaps_key_and_stops_at_budget(lab: Lab) -> None:
    lab.config["llm"]["connect"] = {"upstream": f"127.0.0.1:{lab.upstream}"}
    port = lab.listen(llm=True)
    sent = {"Authorization": "Bearer placeholder"}
    assert lab.ask("POST", "/api/v1/keys", b"{}", sent, port) == 403
    codes = []
    forwarded = 0
    for _ in range(3):
        code = lab.ask("POST", gateway.LLM_PATH, b"{}", sent, port)
        codes.append(code)
        if code == 200:  # each reply reports cost 0.6; wait for it before the next check
            forwarded += 1
            _settle(lab, 0.6 * forwarded)
    assert codes == [200, 200, 403]
    assert Upstream.seen[0][2]["authorization"] == "Bearer real-key"
