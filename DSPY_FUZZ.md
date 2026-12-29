# Fuzz and replay at one injection point

Fix 7 of the DSPY agent work. The agent could send a payload once and read the response, but it had
no cheap way to try a whole set of payloads at one input and tell a real hit from noise. A single
guess misses the variant that lands; reading one response in isolation misses the small change that
gives an injection away. This fix adds a Burp-Intruder-style fuzz tool: mark one injection point,
replay a payload set at it, and rank each response against a benign baseline so the deviation that
matters stands out.

## 1. What the research says

Parameter fuzzing is a settled practice, and the design follows it rather than inventing one:

- Burp Intruder and ffuf are the reference tools. Intruder's Sniper mode marks a single injection
  point and iterates a payload list through it; ffuf is the same idea on the command line, with a
  FUZZ marker in the request. This fix uses exactly that: one FUZZ marker, one payload set.
- A hit is told from noise by diffing the response against a baseline. ffuf filters on size and
  status (`-fs`, `-mc`); Intruder's grep-match flags responses that contain an error string. The
  signals here are the same set: status change, body-length delta, reflection of the payload, and a
  database or stack error string in the body.
- Payloads come from per-class lists. SecLists ships category files (SQLi, XSS, and so on); the
  built-in sets here are trimmed versions of those, generic to any target.
- Successful patterns are refined, not abandoned. LLM-Fuzzer and similar seed-pool fuzzers keep a
  hit and mutate it. This fix does a bounded version: the first standout is mutated once with
  generic WAF-evasion variants (url-encode, double-encode, case-mix a tag) and those are replayed.
- Across all of it, the fuzzer finds leads; proof is a separate step. The agent still has to confirm
  a standout in-band, which is why the tool's report ends every run pointing back to the HTTP tools.

## 2. The design

The tool is a set of pure functions plus one closure that shares the ReAct loop's session and
budget:

- `fuzz_payloads(name)` returns the built-in set for a class (sqli, xss, path-traversal, cmdi) or,
  for any other name, splits it on `;` into an inline list.
- `fuzz_signal(base_status, base_len, status, text, payload)` is the baseline diff for one response:
  it flags a status change, a body-length delta past a threshold, reflection of the payload, and a
  database error string, and marks the response interesting if any of those fired. Pure, so it is
  tested without a network.
- `fuzz_report(...)` ranks the signals interesting-first (database error, then reflection, then any
  change, then size) and renders a compact table the agent reads.
- `_parse_fuzz_request(request, mode)` validates the request line and enforces that POST fuzzing
  only runs under an active scope, the same gate the POST tool has.
- `_make_fuzz_tool(...)` builds the `fuzz` tool over the loop's `requests.Session`, its shared
  budget counter, and its recorder, so a fuzz request carries the logged-in session and is counted
  and scored exactly like an `http_get`/`http_post` request.

The agent calls `fuzz("GET /rest/products/search?q=FUZZ", "sqli")`: a benign baseline is sent, then
each payload, then up to a couple of mutations of the first standout, and the ranked table comes
back. For a POST the form body carries the marker, for example
`fuzz("POST /login username=FUZZ&password=x", "sqli")`.

The tool is added to the react and react_memory tool lists only when the run sets `DSPY_FUZZ`, the
same gating pattern the out-of-band callback uses with `CALLBACK_BASE`. With the flag unset the tool
is never offered, so the default prompts and the recorded benchmark grids are byte-for-byte
unchanged.

## 3. Budget and the 40-request parity

Every send a fuzz call makes, the baseline included, is a real target request through the gateway,
drawn from and counted against the same shared budget counter as every other tool request. A fuzz
call is additionally capped at `FUZZ_MAX_TRIES` sends, so one call cannot drain the budget on its
own, and it stops the moment the shared budget is spent. There is no separate accounting: the
40-request cap still counts each target request once, whoever sent it.

## 4. Validation (free checks)

- `tests/test_harness_dspy.py` covers the new code: `fuzz_payloads` returns a class set or an inline
  list; `_mutate_payload` produces bounded WAF-evasion variants; `fuzz_signal` flags a database
  error, reflection and a length change, and stays quiet on a baseline match; the `fuzz` tool
  replays against a baseline and flags a seeded SQL-error injection, respects the shared budget, and
  rejects a bad request line or a POST under a passive scope before sending anything; and react adds
  the fuzz tool only when `DSPY_FUZZ` is set.
- ruff and mypy stay green and the full suite passes with no change to any existing test, so the
  capability adds and nothing regresses.

## 5. Running it live

Fuzzing is off unless the run asks for it. Set the flag and launch the run as usual:

    # then launch the run with DSPY_FUZZ=1

With the flag set, the agent sees the fuzz tool in its tool list and uses it where an input looks
injectable; with it unset, nothing changes. Live-fire stays a manual launch.

## 6. Limits

- The payload sets are small and generic on purpose. They cover the common shapes of each class, not
  every variant; a target that needs a bespoke payload still needs the agent to write one and send
  it with the HTTP tools.
- A database-error signature is a strong lead, not a proof. It shows the payload reached the query
  layer; demonstrating impact (reading data, a working union, an out-of-band hit) is the follow-up
  the agent still makes in-band or through the callback tool.
- Baseline diffing assumes the endpoint answers consistently. A page whose length changes on every
  request (a nonce, a timestamp) will show length deltas that are not a signal; status, reflection
  and error strings still carry.

## 7. References

- PortSwigger, Burp Intruder attack types (Sniper and the single injection point):
  https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/positions
- ffuf, the command-line web fuzzer (FUZZ marker, size and status filters):
  https://github.com/ffuf/ffuf
- SecLists, payload and parameter wordlists by class:
  https://github.com/danielmiessler/SecLists
- GPTFuzz / LLM-Fuzzer, seed-and-mutate fuzzing loops that keep and refine a successful pattern:
  https://github.com/sherdencooper/GPTFuzz
