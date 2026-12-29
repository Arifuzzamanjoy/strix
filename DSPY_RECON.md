# Active recon from the client JS bundle

Fix 6 of the DSPY agent work. The agent used to see only what the recon path list and one
rendered page handed it: a shell of HTML and whatever forms the DOM exposed after scripts ran. A
single-page app keeps most of its real attack surface somewhere else, in the JavaScript bundle:
the routes the router knows, the API paths the client calls, the query parameters those calls
carry. This fix crawls that bundle, pulls the routes and parameter names out of it, and hands them
to the planner as leads, so the agent probes paths it would otherwise never have named.

## 1. What the research says

Pulling endpoints out of client JavaScript is a standard recon step, not a novel one. The tools
that do it are regex scanners over the bundle text:

- LinkFinder and its successor xnLinkFinder grep minified bundles for quoted strings that look like
  server paths, then report them as candidate endpoints. They are deliberately broad and noisy.
- katana crawls with `-jc` (crawl JS) and `-kf` (known files) to reach the same routes by following
  what the bundle references.
- Source maps, when a build ships them, give the original paths directly; most production builds do
  not, so the regex pass over the minified text is the reliable floor.

The shared lesson across these tools is that the output is leads, not findings: a quoted path in a
bundle is a guess until something actually requests it and sees a response. PentestOps and similar
agent writeups keep the model in the planning role for exactly this reason, feeding it the scanner
output as context rather than letting it treat a matched string as a proven route. Everyone who
runs these scanners also filters hard, because a bundle is full of static asset URLs (its own
chunks, fonts, images) that are not attack surface.

## 2. The design

Active recon runs once, after the recon path list and the optional rendered page, before the
model loop. It is a small set of pure functions in `runner.py`:

- `extract_endpoints(text)` is the regex pass. A quoted string that looks like a server path (
  starts with `/`, more than one character) becomes a candidate route; a query key inside such a
  string becomes a candidate parameter. Static assets are dropped by extension (`.js`, `.css`,
  `.map`, images, fonts, media). Both lists are deduplicated in first-seen order. Only the first
  two million characters of a bundle are scanned, so one huge file cannot stall recon.
- `discover_surface(fetch)` drives the crawl. It fetches `/`, extracts from the HTML, reads the
  `<script src>` tags to find the bundles (same-origin `.js` only), fetches up to three of them, and
  extracts from each. It returns a plain recon entry: the scripts seen, the routes and params found
  (capped at 40 and 30), and how many requests it spent. `fetch` is injected, so the crawl is
  tested without a network.
- `run_active_recon(base, room)` builds the budgeted `fetch` closure (each GET goes to the target
  through the gateway, like any recon request) and records the exact budget consumed, a failed
  fetch included.

The surface feeds the attack state, which is what the planner and the agent actually read.
`AttackState` gained a `discovered` list; `build_attack_state` merges the discovered parameters
into the inputs the agent already knows and sets `discovered` to the routes; `render_attack_state`
adds a `discovered routes (unprobed): ...` line. The wording is deliberate: these are unprobed
leads. `react_memory` seeds its initial attack state from the discovery entry, so the routes are in
front of the model from the first step, not only after it has reached them itself.

## 3. Budget and the 40-request parity

Each bundle fetch is a real target request through the gateway, so it is charged like one. Active
recon draws only on what is left after the catalog is funded and the rest of recon has run:

    room = budget - catalog_budget - len(observations) - browser_spent

and spends at most four requests inside that room (homepage plus up to three bundles,
`RECON_DISCOVERY_CAP`). The budget the model has for its own loop is reduced by exactly what recon
spent, read back from the recon entry, so the 40-request cap still counts every target request once
and the catalog floor is never touched. When there is no room, active recon spends nothing and
returns an empty surface.

Active recon is on by default. One toggle, `DSPY_RECON`, turns it off (`DSPY_RECON=0`); unset or any
other value leaves it on. Off, the call site returns the same empty surface a no-room crawl does, so
nothing downstream shifts and no target request is made. The default-on means a run that sets
nothing, and so every recorded grid, is byte-identical to before the toggle existed. The toggle is
there only so the ablation can read active recon's own contribution against a baseline with it off.
`active_recon_enabled()` is the one place that reads the variable. The adapter carries `DSPY_RECON`
into the container only when the launching shell set it (the runner reads it from its own env), so a
default run's container environment is untouched.

## 4. Validation (free checks)

- `tests/test_harness_dspy.py` covers the new functions: `extract_endpoints` finds routes and
  params and drops static assets; `discover_surface` crawls bundles within budget off an injected
  fetch; `run_active_recon` stops at the request room; `build_attack_state` threads the discovered
  surface into inputs and the discovered list; `react_memory` seeds the attack state from the
  discovery entry; and `main` runs active recon and records the surface.
- ruff and mypy stay green and the full suite passes with no change to any existing test, so the
  capability adds and nothing regresses.

## 5. Running it live

Active recon needs no extra infrastructure and is on by default: an ordinary DSPY run crawls the
bundle against whatever target the run points at, inside the existing budget, with nothing separate
to launch. A live run against a single-page target (Juice Shop is one) is where its value shows,
because that is where the HTML shell hides the routes; the fenced launch is the ordinary one.

To measure what active recon adds, the ablation runs one arm with `DSPY_RECON=0` (recon off,
everything else at its default) as the baseline, and one arm with it left on; the difference in
proven and real-exploit counts is recon's contribution. Setting `DSPY_RECON=0` in the launching
shell is enough: the adapter forwards it into the container for that run only.

## 6. Limits

- The regex pass is noisy by design. Some discovered routes will be dead ends or client-only paths;
  they cost the model a look, not a request, until it chooses to probe one.
- A minified bundle with no quoted paths (heavy obfuscation, or paths built by string concatenation
  at runtime) yields little. The rendered page and the recon path list still cover that case.
- Discovery is read-only context. A discovered route is proven only when the agent requests it and
  the verify step sees a real response, the same bar every other lead is held to.

## 7. References

- GerbenJavado, LinkFinder (regex endpoint discovery in JavaScript files):
  https://github.com/GerbenJavado/LinkFinder
- xnLinkFinder (successor, broader extraction and parameter discovery):
  https://github.com/xnl-h4ck3r/xnLinkFinder
- ProjectDiscovery, katana crawler (`-jc` JS crawl, `-kf` known files):
  https://github.com/projectdiscovery/katana
- OWASP Web Security Testing Guide, information gathering: reviewing client-side code and mapping
  application entry points.
