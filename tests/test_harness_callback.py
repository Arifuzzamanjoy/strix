"""The out-of-band (OAST) callback collaborator: records phone-homes, correlates them to a token."""

from __future__ import annotations

import json
import urllib.request

from harness.callback import POLL_PREFIX, CallbackServer, _token_of


def _get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 (loopback test server)
        return response.status, response.read().decode()


def _poll(server: CallbackServer, token: str) -> dict[str, object]:
    _status, body = _get(f"{server.base_url}{POLL_PREFIX}{token}")
    data = json.loads(body)
    assert isinstance(data, dict)
    return data


def test_token_of_reads_path_then_query_then_host_label() -> None:
    # The first path segment is the token when present.
    assert _token_of("abc123", {}, "collab:80") == "abc123"
    # Else the ?t= value.
    assert _token_of("", {"t": ["qtok"]}, "collab:80") == "qtok"
    # Else the left-most Host label (the <token>.collab DNS shape).
    assert _token_of("", {}, "deftok.collab.test:80") == "deftok"
    # A bare IP or a host with no sub-label carries no token.
    assert _token_of("", {}, "127.0.0.1:80") == ""
    assert _token_of("", {}, "localhost") == ""


def test_server_records_a_hit_and_correlates_it_to_the_token() -> None:
    with CallbackServer() as server:
        token = CallbackServer.token()
        assert _poll(server, token)["count"] == 0  # nothing yet

        status, body = _get(server.url(token, "/ssrf"))
        assert status == 200 and body == "ok"  # the collaborator acks the phone-home

        data = _poll(server, token)
        assert data["count"] == 1
        hit = data["hits"][0]
        assert hit["token"] == token and hit["method"] == "GET"
        assert hit["path"] == f"/{token}/ssrf"  # the full planted path is kept as evidence


def test_server_reads_the_token_from_a_query_value() -> None:
    with CallbackServer() as server:
        marker = "qtoken99"
        _get(f"{server.base_url}/?t={marker}")
        assert _poll(server, marker)["count"] == 1


def test_server_poll_route_is_never_itself_recorded_as_a_hit() -> None:
    # Polling reads the registry; it must not look like a callback, or the agent's own checks
    # would count as hits and every blind probe would read as proved.
    with CallbackServer() as server:
        token = CallbackServer.token()
        _poll(server, token)
        _poll(server, token)
        assert _poll(server, token)["count"] == 0


def test_server_wait_returns_on_a_hit_and_times_out_otherwise() -> None:
    with CallbackServer() as server:
        hit_token = CallbackServer.token()
        _get(server.url(hit_token))
        assert server.wait(hit_token, timeout=1.0) is True
        assert server.wait("never-hit", timeout=0.1) is False


def test_server_url_and_token_helpers() -> None:
    with CallbackServer() as server:
        token = CallbackServer.token()
        assert len(token) == 16 and token.isalnum()
        assert server.url(token) == f"{server.base_url}/{token}"
        assert CallbackServer.token() != token  # a fresh token each call
