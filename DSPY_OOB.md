# Out-of-band confirmation for blind bugs

The agent could already prove a flaw the target shows it: a leaked error, another user's object,
a JavaScript dialog firing. It had no way to prove a flaw the target does not show it. A blind
SSRF, a stored or blind XSS that fires in someone else's page, an SQL injection whose only effect
is a database lookup, a command injection with no output: all four leave the response unchanged,
so the agent either guessed or stayed silent. This capability gives it the one honest proof those
bugs have, an out-of-band callback, without changing the model or the request budget.

## 1. What the research says

Out-of-band application security testing (OAST) is the standard answer. PortSwigger's Burp
Collaborator introduced it: the scanner plants a unique address in a payload and watches a server
it controls for the interaction. ProjectDiscovery's interactsh is the open-source form, a
self-hosted collaborator that records DNS, HTTP and SMTP interactions and correlates each back to
the token that caused it. The agent-driven write-ups make the same point directly: without an OOB
channel the agent cannot confirm blind SSRF, XXE, SQLi or RCE at all, so the recent pentest-agent
tooling mints a token, plants it, and polls the collaborator read-only for the hit. The privacy
note in that tooling is why this one is self-hosted on the fence: a shared public collaborator
shows whoever runs it that a callback happened, with source address and timestamp, so the lab runs
its own and nothing leaves. For the database case the classic trick is a function that forces an
outbound lookup, such as `xp_dirtree` on SQL Server or `UTL_HTTP.REQUEST` on Oracle.

## 2. The design

Two halves, decoupled so the collaborator is ground truth the agent cannot fake:

- `harness/callback.py` is the collaborator, pure standard library, run beside the harness and
  never copied into the agent image. It records every inbound request under the token it carries
  (the first path segment, a `?t=` value, or the left-most Host label) and answers a read on the
  reserved `/__poll/<token>` path with the hits it has seen. A poll is never itself recorded, so
  the agent's own checks cannot look like hits.

- The agent gets one `callback` tool (`containers/dspy-agent/runner.py`). `callback("new")` mints a
  unique collaborator URL to plant; `callback("new", "<class>")` returns a ready payload for ssrf,
  blind-xss, blind-sqli or blind-rce with the URL filled in; `callback("check")` polls for the hit.
  The generic exploit templates gained those four blind classes, each a target-agnostic payload
  shape with a `{callback}` placeholder, not an answer for any one app.

The plan-act-verify loop closes on the collaborator, not on the agent's say-so: `verify_subgoal`
marks a blind-class subgoal `achieved` only when a callback for it was recorded this round, the
same way an in-band class needs a fired dialog or a returned object. This follows the ATOBench
lesson already baked into the memory loop, that an agent's own verdict is unreliable when the
evidence is thin.

## 3. Budget and the 40-request parity

The parity story is about requests to the target, and it is unchanged. Three costs:

- Minting a token is a local string, no request.
- Planting the payload rides on the one `http_get` / `http_post` / `browse` call that carries it,
  at that call's normal cost (1, or the measured browser rate). There is no extra charge for the
  URL being a collaborator URL.
- Polling the collaborator is a request to harness infrastructure, not to the target and not
  through the gateway, so it is not charged against the target request budget, exactly as the
  technique lookup is not. A per-run poll cap (`CALLBACK_MAX_POLLS`) stops a model spinning on it.

So the agent still makes the same number of requests at the target as every other framework under
the same scope. This is a capability addition, like the browser and the technique library before
it, not a budget or model change. The collaborator is off unless a run sets `CALLBACK_BASE`, so an
ordinary run and the recorded benchmark grids are byte-for-byte unaffected: the agent builds no
callback tool and the prompt is identical.

## 4. Validation (free checks)

- `tests/test_harness_callback.py` stands up the real collaborator and asserts it records a hit,
  correlates it to the token by path and by query, never records a poll, and times out cleanly on
  a token that was never hit.
- `tests/test_harness_dspy.py` drives the agent's `callback` tool end to end against a real
  collaborator (mint, phone home, confirm), checks the ready-payload fill and the poll cap, and
  checks that `verify_subgoal` confirms a blind class only on a recorded callback.
- ruff, mypy and the full suite stay green, with no change to any existing test, so the capability
  adds and nothing regresses.

## 5. Running it live

Live-fire stays a manual launch. Stand up the collaborator on the fenced network and point the
agent at it:

    uv run --no-sync python -m harness.callback --host <fenced-ip> --port 8600
    # then launch the run with DSPY_CALLBACK_BASE=http://<fenced-ip>:8600

The one piece that is exercised only in a live run is reachability: the target (for SSRF or
out-of-band SQLi) or a viewer (for stored XSS) must be able to reach the collaborator on the fence.
For the self-contained classes, the agent's own headless browser rendering a stored payload is the
viewer, so a blind XSS confirms over the agent-to-collaborator path alone.

## 6. Limits

- A lab target decides which blind classes are reachable. Juice Shop runs on SQLite, which makes no
  outbound lookup, so out-of-band SQLi will not confirm there; the mechanism is general and holds
  for a database that can.
- A recorded callback proves that the payload caused an outbound request. It does not by itself
  prove impact beyond that (what was read, how far the SSRF reached); that is a follow-up the agent
  still has to make in-band.

## 7. References

- PortSwigger, Burp Collaborator and out-of-band application security testing (OAST):
  https://portswigger.net/burp/documentation/collaborator
- ProjectDiscovery, interactsh (self-hosted OAST collaborator):
  https://github.com/projectdiscovery/interactsh and
  https://docs.projectdiscovery.io/opensource/interactsh/overview
- Agent-driven OAST, mint-token and poll pattern: Agentic-Bug-Hunter `commands/oob.md`
  (https://github.com/awarexone/Agentic-Bug-Hunter/blob/main/commands/oob.md); OAST callback
  fabric PRs on failsafe-security/artex (#22) and Goliath (#24).
- Self-hosting for privacy (callback, source address and timestamp are visible to whoever runs the
  collaborator): the ptai client notes and the brandefense out-of-band callback fabric report.
- Database-driven lookups for out-of-band SQLi (`xp_dirtree`, `UTL_HTTP.REQUEST`): standard
  pentest references on OOB extraction.
