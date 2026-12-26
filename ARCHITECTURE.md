# Harness architecture: supporting many agent frameworks

Status: **partly built** — the core seams described here are now in the tree (see §7); the
rest stays a roadmap. This document describes how to realign the benchmark harness so that
adding a new agent framework is one adapter file plus config, while keeping scoring
framework-neutral, adding an optimizer axis, and keeping external / copyleft tools cleanly
separated. The realized seams leave Strix and Cairn behaving exactly as before.

The subject is the harness (`harness/`), the guarded runner and benchmark that compare
pentest agents against a local target behind a network fence. The engine under test (the
`strix/` package) is unchanged.

## 1. Where we are today

The harness already has most of the right seams; the gaps are a few framework-specific
assumptions that leak into shared code.

**The adapter contract** (`harness/frameworks/base.py`):

- `Framework` (ABC) — `name`, a `needs_llm_route` class flag, and the lifecycle
  `problems()` / `start(run)` / `poll()` / `collect(run) -> Outcome`, plus inherited
  `stop()` and `spawn()`.
- `RunContext` (frozen) — `run_id`, `run_dir`, `scope`, `targets`, `fence`, `model`,
  `api_key`, `api_base`, `seconds`, and `rules()` (the instruction text handed to the agent).
- `Outcome` — `summary: dict`, `findings: list[dict]`, `cost_usd`, `note`, `cut_short`.

**The registry** (`harness/frameworks/__init__.py`) is a hardcoded dict:
`FRAMEWORKS = {"strix": Strix, "cairn": Cairn}`. The `--framework` choices come from
`sorted(FRAMEWORKS)`.

**The fence** (`harness/fence.py`) puts each run on an isolated Docker network with a gateway
that answers for the in-scope hosts; an optional `LlmRoute` exposes a model endpoint at
`llm.gateway:8079` that swaps in the real key and caps spend at `scope.max_budget_usd`. A
framework sets `needs_llm_route = True` to have its model calls routed and capped there
(Cairn). Strix instead calls OpenRouter directly, bounded by its own `--max-budget`, which
the adapter sets from `scope.max_budget_usd`.

**The result schema** (`harness/report.py`) is already "one format for every framework":
`result.json` carries run facts + `requests{forwarded,blocked,failed}` + `cost_usd` +
`key_spend_usd` + `summary` + `findings`, and `evidence.jsonl` normalizes every fact/finding
to one record shape. This is the shared schema we build on.

**The benchmark** (`harness/bench.py`) walks a frameworks × models × repeats grid, caps each
cell at the budget the grid has left, and (on this branch) auto-scores the **Proven flaws**
column from the target itself via `harness/lab.py` — reset Juice Shop to a fresh container,
diff `GET /api/Challenges` before/after, count what the app marks solved. That scoring is
already framework-neutral: it reads the target, not the agent.

**Two integration styles already exist:**

| | Strix | Cairn |
|---|---|---|
| Code | in this repo (`strix/`) | external, AGPL, not vendored (`CAIRN_DIR`, own image) |
| Model calls | direct to OpenRouter, self-capped | routed + capped via the gateway `LlmRoute` |
| Results | SARIF + run.json | a fact graph + a free-form write-up |

**What leaks today.** One function blocks clean extension: `bench.leads_for()` parses
Strix's SARIF *and* Cairn's fact graph to produce the **Unproven suspicions** count. Every
new framework would have to add a branch here. This is the main thing the realignment moves.

## 2. Target architecture

Four ideas, each a small, independent change.

### 2.1 Adapter manifest + entry-point registry

Give each adapter a declared manifest and discover adapters through Python entry points
instead of a hardcoded dict, so a third-party or external adapter registers by installing a
package — no edit to core.

```python
@dataclass(frozen=True)
class Manifest:
    name: str                 # "pentestgpt"
    kind: str                 # "peer" | "optimizer" | "provider"
    license: str              # "MIT", "AGPL-3.0", "non-commercial", ...
    external: bool            # True => code/image installed separately, never vendored
    commercial_ok: bool       # False => off unless an explicit opt-in flag is passed
    homepage: str
```

- `Framework` grows `manifest: ClassVar[Manifest]`.
- The registry is built from the entry-point group `strix_harness.frameworks`, falling back
  to the in-repo defaults (`strix`, `cairn`, `dspy`). `--framework` choices and the bench
  `frameworks` list resolve against it.
- Adding an agent = write one adapter module + declare the entry point; no change to
  `__main__.py` or `bench.py`.

### 2.2 Shared result schema owns the scoring inputs (the key fix)

Move all framework-specific parsing out of `bench.py` into the adapter that knows the format.

- Add `leads: int | None` to `Outcome` (the adapter's own count of claimed weaknesses: Strix
  from SARIF, Cairn from its facts, a new framework from whatever it writes).
- `bench.py` reads `row["leads"]` straight from the adapter's `Outcome`; `leads_for()` and
  its SARIF/fact knowledge are deleted from the benchmark.
- `findings` and `evidence.jsonl` stay the cross-framework contract; freeze them with a
  schema test so an adapter either conforms or fails loudly.

Result: the benchmark knows nothing about any framework's output format.

### 2.3 Framework-neutral scoring, generalized

The auto-check is the model to follow: **Proven = target-side ground truth, Unproven =
adapter self-report.** Any new peer framework gets Proven for free and only has to report
its own `leads`. Generalize `lab.py` behind a small protocol so the ground-truth source is
swappable (Juice Shop today; a CTF flag check, a WebGoat lesson API, or a seeded-bug oracle
later):

```python
class Scoreboard(Protocol):
    def reset(self) -> list[Challenge]: ...   # fresh target, returns what is already solved
    def solved(self) -> list[Challenge]: ...  # what is solved now
```

`JuiceShop` becomes one `Scoreboard`. The benchmark depends on the protocol, not on Juice
Shop. The "fresh target per cell + diff" logic is unchanged.

### 2.4 Three integration kinds

Document and support three distinct ways to plug in, so each candidate has an obvious home.

- **Peer framework** (`kind="peer"`) — runs an agent against the target: Strix, Cairn,
  PentestGPT, PentAGI, OpenHands. The adapter maps lifecycle + results. External ones follow
  the Cairn pattern (§2.5).
- **Optimizer** (`kind="optimizer"`) — wraps a peer framework and tunes it across the bench
  `repeats` loop: TextGrad, DSPy optimizers. New seam, distinct from `Framework`:

  ```python
  class Optimizer(Protocol):
      def propose(self, history: list[Score]) -> RunConfig: ...  # next instruction/params
      def update(self, config: RunConfig, score: Score) -> None: ...  # learn from the result
  ```

  The objective is the shared score (proven count, or proven minus a cost penalty). The
  optimizer's own meta-LLM calls go through the gateway `LlmRoute`, so they are budget-counted
  like any other spend. This answers "does tuning raise the proven-flaw count?" — a new axis,
  not a new agent.
- **Model / tool provider** (`kind="provider"`) — not a new adapter: a model served through
  the gateway (any OpenRouter model, a Hermes model and its function-calling format), or an
  authoring substrate (LangGraph, AutoGen) used to *build* a peer adapter. These land in the
  bench `models` list or as a library dependency of some peer adapter, not as a framework.

### 2.5 Licensing separation

Keep the core harness MIT-clean and never vendor copyleft or non-commercial code.

- `external=True` adapters shell out to separately-installed code or a prebuilt image (as
  Cairn does via `CAIRN_DIR` + its worker image). The adapter's `problems()` preflight refuses
  to run when that code/image is absent, with a clear message — it never pulls it in.
- The manifest records each adapter's license. A **license gate** keeps `commercial_ok=False`
  adapters (e.g. CAI, see §3) off unless the operator passes an explicit opt-in flag, so a
  commercial benchmark can't silently include a research-only tool.
- Cairn stays exactly as it is: external, AGPL, routed through the gateway, copied-out
  evidence. This section just names the rule it already follows so new tools follow it too.

## 3. Candidate frameworks and how each plugs in

Licenses are from each project's own repo where checked; a few are third-party-sourced and
flagged. Confirm the `LICENSE` file before shipping any adapter.

| Framework | What it is | License | Plugs in as | Effort | Notes |
|---|---|---|---|---|---|
| **PentestGPT** | LLM pentest agent, USENIX Security '24; v1.0 is Docker-first, CLI-driven, agentic | MIT (mirror; confirm on repo) | peer (external) | Medium | Direct Strix/Cairn peer; research prototype; parse its task-tree/report output into `findings`/`leads` |
| **PentAGI** | Self-hosted autonomous pentest; Docker Compose multi-agent, 20+ built-in tools (nmap, sqlmap, metasploit) | MIT (repo; EULA adds use terms) | peer (external) | High | Heavy: brings a compose stack; must run **inside our fence**, not its own isolation |
| **TextGrad** | "Textual gradient descent" — backprops LLM feedback to optimize prompts/params; PyTorch-style API | MIT | optimizer | Medium | Wrap around Strix; objective = proven count; its feedback LLM goes through the route |
| **DSPy** | Program-not-prompt pipelines + optimizers (MIPRO) | MIT | optimizer / provider | Medium | Either an optimizer (like TextGrad) or author a peer adapter as a DSPy program |
| **OpenHands** | General software agent with its own Docker runtime | MIT | peer (external) | High | Powerful but general, not pentest-specific; its runtime must be constrained to our fence |
| **Hermes** | Nous Research: Hermes models + `Hermes-Function-Calling` (XML tool-call format); a separate `hermes-agent` runtime also reported | model MIT; `hermes-agent` MIT per third-party blogs (unverified) | provider (model) / possibly peer | Low (provider) | Treat as a model in the `models` list first; the standalone agent framework needs verification before an adapter |
| **LangGraph** | Graph agent orchestration (LangChain) | MIT | provider (substrate) | — | A way to *build* an adapter, not a drop-in pentest agent |
| **AutoGen** | Microsoft multi-agent framework | code MIT, docs CC; successor "Microsoft Agent Framework"; fork AG2 Apache-2.0 | provider (substrate) | — | Substrate; note the maintenance/fork churn before depending on it |
| **CAI** | Alias Robotics "Cybersecurity AI" agent framework | **mixed**: MIT base + Alias additions research/non-commercial only; repo archived Aug 2026 | peer (external), **gated** | Medium | License blocks commercial/production use — add only behind the `commercial_ok=False` opt-in, if at all |

## 4. Top 3 to add first

1. **PentestGPT** — the closest apples-to-apples peer to Strix and Cairn: purpose-built for
   pentesting, MIT, academic pedigree, Docker-first. It is the highest-value *comparison* and
   fits the external-adapter pattern Cairn already proves out. Build it first.
2. **PentAGI** — a second independent autonomous pentest agent, MIT, Docker-native (matches the
   fenced-container model) with a real tool suite. More integration work (a compose stack on
   the fence) but broadens the comparison beyond two frameworks.
3. **TextGrad** — the one Maverick named, and the most leverage per line: not another agent but
   an *optimizer* that tunes an existing adapter's instruction across repeats, scored by the
   framework-neutral proven count. It opens the "can we make a given framework better?" axis
   and exercises the new `Optimizer` seam. MIT, and its extra calls are already budget-bounded.

Hermes is worth wiring as a **model** in the `models` list early (cheap, no adapter). CAI is
explicitly **not** recommended for a first add: its non-commercial terms make it a liability
in a benchmark others may run commercially — it is the reason the license gate exists.

## 5. Migration plan

Each step ships on its own and leaves existing frameworks working unchanged until the step
that deliberately changes behavior; that step is guarded by tests.

| Step | Change | Risk | Guard |
|---|---|---|---|
| 0 | Freeze `Outcome` / `result.json` / `evidence.jsonl` as the contract (doc + schema test) | Low | New test only |
| 1 | Move `leads_for()` into adapters as `Outcome.leads`; `bench.py` reads it | Medium | Compare counts on a saved run before/after; keep Strix/Cairn output identical |
| 2 | Adapter `Manifest` + entry-point registry; keep hardcoded defaults | Low | Registry test; defaults unchanged |
| 3 | Generalize `lab.py` behind a `Scoreboard` protocol (Juice Shop = one impl) | Low–Med | Existing lab tests still pass |
| 4 | First external peer adapter: **PentestGPT**, behind the external-tool preflight | Medium | No core change; adapter-local tests + one live smoke run |
| 5 | **PentAGI** adapter (compose stack on the fenced network) | High | Verify the fence still holds (`verify-fence`) with its containers attached |
| 6 | `Optimizer` seam + **TextGrad** optimizer over Strix; objective = proven count | Medium | Budget guard already bounds the extra calls; mock-run test like the bench budget test |
| 7 | License gate + `commercial_ok` opt-in; document CAI as opt-in only | Low | Gate test |

## 6. Risks and non-goals

- **Do not vendor** AGPL (Cairn) or non-commercial (CAI) code into this repo — adapters shell
  out to separately-installed code and declare the license.
- **Do not let an external agent's own sandbox replace the fence.** OpenHands and PentAGI ship
  their own isolation; they must run *inside* our fenced network, reaching the target only
  through the gateway. Re-run `verify-fence` whenever a new external adapter attaches containers.
- **Optimizer cost.** Optimizers multiply model calls; the existing per-cell and grid budget
  guards bound this, but set conservative budgets and expect optimizer runs to cost more.
- **Single-run noise.** The proven count varies run to run; comparisons across frameworks or
  optimizer iterations need repeats, not one run (already noted in `BENCHMARK.md`).
- **Non-goal (now):** no refactor of existing Strix/Cairn behavior, no change to the engine,
  no new paid benchmark runs. Strix stays the default framework.

## 7. Status: what is built on this branch

The realignment above is no longer only a proposal — most of its seams are now in the tree,
with Strix and Cairn behaving exactly as before:

- **Adapter manifest + entry-point registry** (§2.1) — `Manifest` on every adapter; the
  registry is discovered via the `strix_harness.frameworks` entry-point group with the in-repo
  defaults winning on a name clash.
- **Framework-neutral scoring** (§2.3) — the per-adapter `leads` count replaces the central
  `bench.leads_for()` branch; `lab.py` sits behind a `Scoreboard` protocol (Juice Shop is one
  impl).
- **License gate** (§2.5, §2.4) — `license_gate()` keeps `commercial_ok=False` adapters off
  unless `--allow-noncommercial` is passed.
- **Container confinement** — `harness/hardening.py`: one place decides how an agent container
  is confined (all capabilities dropped, `no-new-privileges`, read-only root with declared
  writable paths, non-root user, the scope's resource caps), so a new adapter inherits it
  instead of re-deciding it. The gateway was already hardened; the containers running agent
  code were not. See [`SANDBOX.md`](SANDBOX.md) for the research behind each control, what this
  host can and cannot enforce, and the two items that need a daemon change.
- **Optimizer seam** (§2.4) — `harness/optimize.py`: the `Optimizer` protocol, a shared
  `Score`, and `TextualOptimizer`, a minimal textual-gradient hill climb (base instruction,
  one refinement per step, then exploit the best). No model or network, so the benchmark can
  tune without extra spend; a feedback source on the gateway route can replace the fixed
  refinements later, budget-counted like any call. This is the TextGrad slot from §4; a full
  TextGrad wrapper can implement the same protocol.

**One new peer framework: DSPy, not AutoGen.** The brief asked for one of DSPy or AutoGen.
DSPy is added as a **peer adapter authored as a DSPy program** (the `dspy` framework —
`harness/frameworks/dspy_agent.py` + `containers/dspy-agent/`), which the §3 table lists as an
option for DSPy. It was chosen over AutoGen because:

- **It fits the existing model path with no new egress.** DSPy's `dspy.LM` is an
  OpenAI-compatible client, so the agent's calls route through the gateway `LlmRoute` and are
  budget-capped exactly like Cairn's — the key never enters the container. AutoGen would need
  the same wiring around a heavier multi-process, multi-agent runtime.
- **It is a single stable MIT dependency.** AutoGen is mid-split across `autogen-core` /
  `autogen-agentchat`, the "Microsoft Agent Framework" successor, and the AG2 fork; pinning a
  stable surface is extra work for little benchmark gain today (§3 flags this churn).
- **It doubles as the optimizer substrate** the roadmap wants (DSPy's own optimizers), so one
  dependency serves both the peer adapter and the optimizer axis.

The DSPy agent does read-only recon through the gateway, asks a `dspy.Predict` module to name
the weaknesses it sees, and writes them as findings for the host adapter to collect. It runs
in one fenced container from a prebuilt image (`make dspy-image`), mirroring Cairn's
external-container lifecycle. A model or adapter failure degrades to recon-only findings
rather than failing the run. AutoGen and PentestGPT remain future work; the registry and
manifest make either a package-install away, with no core edit.

## Sources

- TextGrad — repo: https://github.com/zou-group/textgrad · paper (arXiv 2406.07496):
  https://arxiv.org/abs/2406.07496 · Stanford HAI: https://hai.stanford.edu/news/textgrad-autograd-text
- PentestGPT — repo: https://github.com/GreyDGL/PentestGPT · paper (arXiv 2308.06782):
  https://arxiv.org/abs/2308.06782 · USENIX Security '24: https://www.usenix.org/conference/usenixsecurity24/presentation/deng
- CAI — repo: https://github.com/aliasrobotics/cai · LICENSE: https://github.com/aliasrobotics/cai/blob/main/LICENSE · paper (arXiv 2504.06017): https://arxiv.org/html/2504.06017v1
- PentAGI — repo: https://github.com/vxcontrol/pentagi · EULA: https://github.com/vxcontrol/pentagi/blob/main/EULA.md · site: https://pentagi.com/
- Hermes — Hermes-Function-Calling: https://github.com/NousResearch/Hermes-Function-Calling · Nous Research org: https://github.com/nousresearch · hermes-agent writeup (third-party, unverified): https://agentic-ai.readthedocs.io/en/latest/AgentPlatforms/hermes-agent/
- DSPy — repo: https://github.com/stanfordnlp/dspy
- LangGraph — repo: https://github.com/langchain-ai/langgraph
- OpenHands — repo: https://github.com/All-Hands-AI/OpenHands
- AutoGen — repo: https://github.com/microsoft/autogen
