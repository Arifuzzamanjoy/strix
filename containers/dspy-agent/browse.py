"""Browser driver for the DSPy agent: one page visit per call, reported as JSON.

Run as a subprocess by ``runner.py`` (``python /agent/browse.py '<json command>'``) rather than
in process, because the agent's own model calls may already be inside an event loop and
Playwright's sync API refuses to run there. A subprocess also means a browser that hangs or
crashes is a non-zero exit and a readable message, not a dead agent.

What it is for: the challenges this agent cannot reach with ``requests`` are the client-side
ones. Proving a cross-site scripting flaw means a script actually ran, and the signal for that
is a JavaScript dialog — so every call installs a dialog handler and reports what fired. That is
the difference between "the payload is reflected in the HTML" (a lead) and "the payload
executed" (proof).

It reaches the target the same way everything else does: by the target's own host name, which
resolves to the gateway on the fenced internal network, so the scope's rules apply to a browser
request exactly as to any other. ``--no-sandbox`` is required because the container drops every
capability; the container is the boundary, which is the same trade the sandboxed-agent projects
make.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any


# Bounded so one rendered page cannot swallow the model's whole context.
DOM_SNIPPET = 2500
MAX_FORMS = 12
MAX_DIALOGS = 5
MAX_CONSOLE = 5
DEFAULT_TIMEOUT = 25
# Time to let scripts settle after the document loads. A single-page app builds its DOM here,
# and an injected payload usually fires in this window.
SETTLE_MS = 3000
# Forms, client-side routes and fetch targets: the attack surface a plain GET does not show.
TARGETS = re.compile(r"""(?:action|data-url|href|formaction)=["']([^"'<>\s]{2,120})["']""", re.I)
CHROMIUM = "/usr/bin/chromium"
LAUNCH_ARGS = (
    "--no-sandbox",  # no CAP_SYS_ADMIN by design: the container is the boundary
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--blink-settings=imagesEnabled=false",  # bytes nobody reads, each one a gateway request
    "--disable-remote-fonts",
    "--autoplay-policy=user-gesture-required",
)


def summarise(dom: str) -> dict[str, Any]:
    """The parts of a page worth spending model context on."""
    return {
        "chars": len(dom),
        "snippet": dom[:DOM_SNIPPET],
        "targets": sorted(set(TARGETS.findall(dom)))[:MAX_FORMS],
    }


def _cookie_specs(cookies: list[Any], url: str) -> list[dict[str, str]]:
    """Playwright cookie specs scoped to the target origin, from the session's name/value pairs."""
    specs: list[dict[str, str]] = []
    for cookie in cookies:
        name = str(cookie.get("name") or "")
        if name:
            specs.append({"name": name, "value": str(cookie.get("value") or ""), "url": url})
    return specs


def _writable_tmpdir() -> str:
    """A temp dir on the one writable mount, for Playwright's driver.

    The container's root is read-only and the only writable path is ``$HOME`` (a tmpfs). The
    Playwright Node driver writes its artifacts to ``os.tmpdir()``, which is ``/tmp`` and
    therefore read-only, so it is pointed at ``$HOME`` instead — one tmpfs covers the browser
    profile and the driver's scratch, and the "only $HOME is writable" invariant still holds.
    """
    home = os.environ.get("HOME") or "/home/agent"
    tmp = Path(home) / ".tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(tmp)
    return str(tmp)


def visit(command: dict[str, Any]) -> dict[str, Any]:
    """Load one page, optionally act on it, and report what happened."""
    from playwright.sync_api import sync_playwright  # noqa: PLC0415 (only in the agent image)

    _writable_tmpdir()

    url = str(command["url"])
    actions = command.get("actions") or []
    timeout = int(command.get("timeout") or DEFAULT_TIMEOUT)
    cookies = command.get("cookies") or []
    headers = command.get("headers") or {}
    storage = command.get("storage") or {}
    dialogs: list[str] = []
    console: list[str] = []
    acted: list[str] = []

    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=CHROMIUM, args=list(LAUNCH_ARGS))
        try:
            # A fresh browser starts logged out. Carry the agent's authenticated session in so the
            # single-page app and the lesson flows render as the logged-in user rather than the
            # login page: the cookies the HTTP tools collected (a JSESSIONID, a token cookie), the
            # Authorization header for a token API, and a localStorage seed for a client that keeps
            # its JWT there (Juice Shop). Without this the browser cannot reach an authenticated
            # surface the HTTP tools have already unlocked.
            context = browser.new_context()
            if headers:
                context.set_extra_http_headers({str(k): str(v) for k, v in headers.items()})
            if cookies:
                context.add_cookies(_cookie_specs(cookies, url))
            if storage:
                seed = "".join(
                    f"localStorage.setItem({json.dumps(str(k))},{json.dumps(str(v))});"
                    for k, v in storage.items()
                )
                context.add_init_script(f"try{{{seed}}}catch(e){{}}")
            page = context.new_page()
            # A dialog is the proof that a script ran. Dismiss it so the page keeps going, and
            # keep its text: for a payload like alert(`xss`) that text is the evidence.
            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
            page.on(
                "console",
                lambda m: (
                    console.append(f"{m.type}: {m.text[:200]}")
                    if m.type in ("error", "warning")
                    else None
                ),
            )
            page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
            page.wait_for_timeout(SETTLE_MS)
            for action in actions:
                acted.append(_act(page, action, timeout))
                page.wait_for_timeout(SETTLE_MS)
            result = {
                "ok": True,
                "url": url,
                "title": page.title()[:120],
                **summarise(page.content()),
            }
        finally:
            browser.close()

    result["dialogs"] = dialogs[:MAX_DIALOGS]
    result["console"] = console[:MAX_CONSOLE]
    if acted:
        result["acted"] = acted
    return result


def _act(page: Any, action: dict[str, Any], timeout: int) -> str:
    """Fill or click one selector, reporting what happened rather than raising."""
    selector = str(action.get("selector") or "")
    if not selector:
        return "skipped: no selector"
    try:
        if "value" in action:
            page.fill(selector, str(action["value"]), timeout=timeout * 1000)
            return f"filled {selector}"
        page.click(selector, timeout=timeout * 1000)
    except Exception as exc:
        return f"failed {selector}: {type(exc).__name__}"
    return f"clicked {selector}"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(json.dumps({"ok": False, "error": "usage: browse.py '<json>'"}))
        return 2
    try:
        command = json.loads(argv[1])
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": f"bad command: {exc}"}))
        return 2
    try:
        print(json.dumps(visit(command)))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
