# Autonomous pentest benchmark: Strix, Cairn, DSPy

A fenced, reproducible benchmark that runs several autonomous penetration-testing
frameworks against one shared target under identical limits, and scores them by the flaws
the target itself confirms, not by what each agent claims.

<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-3b82f6?style=flat-square" alt="License"></a>

> A fork of **[usestrix/strix](https://github.com/usestrix/strix)** (Apache-2.0). The Strix
> engine is kept intact and is the default framework under test; this fork adds a benchmark
> harness around it so Strix, [Cairn](https://github.com/oritera/Cairn) and a DSPy-based
> agent can be compared head to head. Credit and the Apache-2.0 notice for the engine stay
> with the upstream project; see [Credit and licensing](#credit-and-licensing).

---

## What this is

The repository is two things that stay cleanly separated:

- **The Strix engine** (`strix/`): the upstream open-source AI pentesting agent, unchanged.
  It is the default framework in the benchmark and is still usable on its own (see
  [The Strix engine](#the-strix-engine)).
- **The benchmark harness** (`harness/`): a thin layer that runs *any* supported framework
  against a local, deliberately-vulnerable target (OWASP Juice Shop) behind a network
  **fence**, under one **scope** (budget, time, request and resource caps), and writes one
  results table. It is what turns "Strix alone" into a level, multi-framework comparison.

Every framework runs the same way: inside the fence, reaching the target only through a
gateway, capped by the same scope, and scored by the same target-side oracle. The only
outbound calls are to your chosen LLM.

## Supported frameworks

| Framework | What it is | Plugs in as | Licence | Where the code lives |
|---|---|---|---|---|
| **Strix** | The upstream AI pentest engine (this repo) | peer, built-in | Apache-2.0 | `strix/` |
| **Cairn** | A separate autonomous pentest agent | peer, **external** | AGPL-3.0 | not vendored, fetched/built separately |
| **DSPy agent** | A small pentest agent authored on [DSPy](https://github.com/stanfordnlp/dspy) | peer, built-in | MIT | `containers/dspy-agent/` + `harness/frameworks/dspy_agent.py` |

Cairn is **external on purpose**: its AGPL-3.0 code is never copied into this repository. The
adapter shells out to a separately-installed copy and a prebuilt worker image, and refuses to
run (with a clear message) if neither is present. The DSPy agent runs from its own small
image on the fence, the same way.

An **optimizer seam** (`harness/optimize.py`) is also in place: an `Optimizer` protocol and a
minimal textual-gradient optimizer that can tune a framework's instruction across the
benchmark's `repeats`, scored by the same proven-flaw count. It is a new axis (can tuning
raise the proven count?), not another agent.

### Adding a framework

A framework is one adapter class plus a declared manifest. Implement `harness.frameworks`'s
`Framework` lifecycle (`problems` / `start` / `poll` / `collect`), give it a `Manifest`
(name, kind, licence, whether it is external, whether it is commercial-use-safe), and either
list it in `_BUILTIN` or register it from another package through the
`strix_harness.frameworks` entry-point group. Built-ins win on a name clash, so a packaged
adapter can never shadow Strix or Cairn. A research-only (`commercial_ok=False`) framework
stays off unless the operator passes `--allow-noncommercial`. The full design (manifests,
the registry, the scoring seam and the licensing rules) is in
[`ARCHITECTURE.md`](ARCHITECTURE.md).

## Scoring: proven vs. unproven

The benchmark fills two columns automatically, and keeps them honest by separating ground
truth from self-report:

- **Proven flaws** come from the **target itself**. With a fresh target per cell, the harness
  brings up a brand-new Juice Shop (nothing solved), runs the framework, then diffs Juice
  Shop's own `GET /api/Challenges` record and counts the challenges that flipped to solved
  during the run. The app sets those flags when a real attack lands, so the count can't be
  faked and the rule is identical for every framework. The benchmark scopes keep the target
  bound off the VM's public IP and hide that same challenge list from the attacker (the scorer
  reads it directly), and the table splits out the challenges solved by a plain page visit.
- **Unproven suspicions** are each adapter's own count of claimed weaknesses: Strix from its
  SARIF, Cairn from its facts, the DSPy agent from what its module writes. Each adapter
  reports its own number, counted its own way, so the column reads down a row rather than
  across the table; the benchmark does no per-framework parsing.

Counting proven flaws the same way is not the same as finding them the same way. The DSPy
agent carries a hand-written catalog of Juice Shop attacks that are known to land, sent before
the model is asked anything, so with `dspy_catalog` on its proven count is a fixed floor for
this one target rather than a measure of the model or the framework. Set `"dspy_catalog": false`
to score the model's own attack choices. Strix has been scored once, in a small separate grid
on another machine (5 runs, 2026-12-28): proven mean 2.6, crafted exploits 0.80. It is too
small to compare against the other numbers here, and its raw rows are not in this repo; every
other Strix figure is cost and coverage only.

A single run is noisy, so raise `repeats` and read the spread, not one number. The full
scoring rules, and what the comparison does and does not control for, are in
[`BENCHMARK.md`](BENCHMARK.md#7-results).

## Quick start (the benchmark)

Requires Linux with a Docker daemon you control (a real VM, because the fence needs Docker's bridge
networking), Python 3.12+, [uv](https://docs.astral.sh/uv/), and an OpenRouter key with a
little credit. [`BENCHMARK.md`](BENCHMARK.md) is the full, copy-pasteable walkthrough; in
short:

```bash
uv sync                                   # install Python deps
cp example.env .env                        # add STRIX_LLM + LLM_API_KEY (never committed)

make juice-shop                            # bring up the local target
make dspy-image                            # build the DSPy agent image
bash setup.sh --with-cairn                 # fetch Cairn + a worker image (optional)

uv run --no-sync python -m harness verify-fence   # confirm the fence holds

cp bench.example.json bench.json           # list frameworks × models to run
cp scope-bench.example.json scope-bench.json
make bench-dry                             # check limits only, no spend
make bench                                 # run the grid, write RESULTS.md
```

The harness reads your key's real spend before each run and caps it at whatever the grid
budget has left, so the total stays within `budget_usd`. Results land in
`pentest_runs/benchmark-<timestamp>/` as `RESULTS.md`, `results.csv/json` and `rows.jsonl`.

The harness internals (fence, scope, gateway, adapters) are documented in
[`harness/README.md`](harness/README.md).

### Reproduce the five arms

Each arm is one `make bench` over a `bench.json` whose `"frameworks"` list selects the arm;
the three DSPy arms share one dspy `bench.json` and differ only by the two env vars shown.
Read the numbers from each run's `pentest_runs/benchmark-<timestamp>/RESULTS.md` — they are
deliberately not reproduced here, so the commands never go stale against the results.

```bash
# 1. Strix       — bench.json "frameworks": ["strix"] (strix.py applies its own capped scope/budget)
make bench

# 2. Cairn       — bench.json "frameworks": ["cairn"]
make bench

# 3. DSPy predict — stripped-down baseline ablation
DSPY_REASON=predict make bench

# 4. DSPy memory  — the default/headline config (DSPY_REASON unset also selects memory)
make bench

# 5. DSPy memory + cross-run KB — opt-in; the store accumulates across repeats, and its
#    payoff is cross-target transfer, not a single repeated target
DSPY_KB_PATH=./kb-store make bench
```

Memory is the DSPy default; `predict` and the KB are documented ablations, not the shipped
configuration.

## The Strix engine

Strix is the upstream project this repo is forked from: autonomous AI penetration-testing
agents that run your code dynamically, find vulnerabilities and validate them with real
proofs-of-concept. It is the default framework in the benchmark and runs on its own, too:

```bash
# install and run a scan (see the upstream docs for the full CLI)
curl -sSL https://strix.ai/install | bash
export STRIX_LLM="openrouter/z-ai/glm-5.3"
export LLM_API_KEY="your-api-key"
strix --target ./app-directory
```

Its toolkit covers an HTTP interception proxy, browser exploitation, a sandboxed exploit
runtime, recon/OSINT, SAST+DAST, a structured vulnerability knowledge base, and multi-agent
orchestration across the OWASP Top 10 and beyond. Every run writes to disk and can be opened
in a local dashboard with `strix view`. For the complete CLI, scan modes, CI/CD integration,
the managed `strix cloud` platform and supported models, see the upstream documentation at
**[docs.strix.ai](https://docs.strix.ai)** and the agent quick reference in
[`AGENTS.md`](AGENTS.md).

## Documentation

- [`BENCHMARK.md`](BENCHMARK.md): end-to-end benchmark quickstart, configuration and scoring.
- [`ARCHITECTURE.md`](ARCHITECTURE.md): the adapter registry, manifests, scoring seam,
  optimizer seam and licensing design, plus how to add a framework.
- [`harness/README.md`](harness/README.md): the guarded runner and the fence internals.
- [`AGENTS.md`](AGENTS.md): using and contributing to the Strix engine from a coding agent.
- [docs.strix.ai](https://docs.strix.ai): the upstream Strix documentation.

## Credit and licensing

This project is a fork of **[usestrix/strix](https://github.com/usestrix/strix)** and the
Strix engine remains the work of its authors, used here under the **Apache License 2.0** (see
[`LICENSE`](LICENSE)). The benchmark harness added by this fork is released under the same
Apache-2.0 licence.

- **Strix**: Apache-2.0 (upstream `usestrix/strix`).
- **Cairn**: AGPL-3.0, external; its source is never vendored here, only shelled out to.
- **DSPy agent**: MIT (built on [DSPy](https://github.com/stanfordnlp/dspy)).

The Strix engine builds on the open-source work of
[LiteLLM](https://github.com/BerriAI/litellm), [Caido](https://github.com/caido/caido),
[Nuclei](https://github.com/projectdiscovery/nuclei),
[Playwright](https://github.com/microsoft/playwright) and
[Bubble Tea](https://github.com/charmbracelet/bubbletea). Thanks to their maintainers.

> [!WARNING]
> **Authorized use only.** This benchmark actively attacks the target you point it at. The
> bundled target (OWASP Juice Shop) is meant to be run locally on a host you control; only
> ever point a framework at systems you own or have **explicit, written permission** to test,
> and stay within the agreed scope. Unauthorized testing is illegal in most jurisdictions.
> You alone are responsible for obtaining authorization and complying with the law. This
> software is provided "as is", with no warranty or liability for misuse.
