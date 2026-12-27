# Memory, chaining and orchestration for the DSPy agent

This note has two jobs. First, **validate the direction** — persistent memory, LLM orchestration,
and a model router for a better ReAct loop — against what is actually state of the art, honestly,
with sources and with the hype marked as hype. Second, **build the smallest change that buys the
most** and measure it blind, before vs after, on the same model the benchmark pins.

Everything here is on branch `dspy-memory-chaining`, cut from the current benchmark head
(`db6cc98`, the form-login agent of §10/`DSPY_ATTACKER.md`) rather than from a pristine
`bench/fair-scoring` — that branch lives only in a sibling worktree, and this work has to extend
the form-login agent, not a copy without it. **Assumption flagged.**

## 1. The hypothesis, stated plainly

The gap we measured is architectural, not a model gap (see `DSPY_ATTACKER.md` — every framework in
`bench.json` runs the *same* `deepseek-v4.1-flash` through the same fenced gateway, Cairn's Pi
worker included, so its `PI_MODEL` is that same flash). Cairn accumulates and chains findings on a
blackboard; our DSPy agent runs one flat, forgetful ReAct loop. The proposed fixes:

1. **Intelligent memory** — more than a flat scratchpad: a persistent, structured store of what the
   agent has found.
2. **LLM orchestration** — a planning pass that re-reads what's known before choosing the next move,
   and follow-up steps spawned off earlier findings so a step-2 discovery seeds a step-9 attack.
3. **A SOTA model router** — send easy steps to a cheap model and hard planning to a strong one.

## 2. What the evidence actually says

### Memory is the real lever, and structure beats a scratchpad

This is well supported, and it is the single most load-bearing finding for us. A 2026 audit of 20
agent frameworks found failures **concentrate in memory management and planning, memory foremost**
(["Hackers or Hallucinators?"](https://arxiv.org/html/2604.05719)). The SOTA memory designs are
real and distinct in shape:

- **Mem0** — rewrites turns into atomic facts and reconciles each against the store with
  ADD/UPDATE/DELETE ([arXiv 2504.19413](https://arxiv.org/pdf/2504.19413)).
- **A-MEM** — Zettelkasten-style notes with LLM-generated keywords/tags and LLM-built links between
  notes (in the [Awesome-Memory-for-Agents](https://github.com/TsinghuaC3I/Awesome-Memory-for-Agents)
  list).
- **MemGPT** — OS-style paging of context in and out of a fixed window.
- **Reflection** — Reflexion's verbal self-feedback and Generative Agents' retrieve-reflect memory
  (surveyed in [MESA, arXiv 2608.10108](https://arxiv.org/pdf/2608.10108)).

For a **pentest** loop specifically, the most relevant result is chaining-oriented memory:
[ChainPen](https://dl.acm.org/doi/10.1145/3833907.3833932) keeps a persistent knowledge graph (a
"Selective Memory Architecture") so that "a password found 50 steps earlier stays accessible," and
["Thinking in Graphs"](https://arxiv.org/html/2610.20902v1) stores the attack graph in Neo4j so an
eight-hop exploit path is one query. **Verdict: real SOTA, directly on point.** A structured,
persistent findings store is the right first move.

### Orchestration helps, but a *light* planner beats a heavy multi-agent one here

Also supported — with an important caveat that pushes back on "borrow Cairn's whole shape":

- Plan-then-execute designs (Plan-and-Execute, ReWOO,
  [LLMCompiler](https://arxiv.org/pdf/2312.04511)) front-load the plan; ReAct interleaves reason and
  act with one LLM call per step, which is right for **exploratory** tasks where the path isn't known
  in advance — i.e. pentesting. ([Plan-and-Execute vs ReAct](https://jacar.es/en/plan-and-execute-versus-react/).)
- [ADaPT](https://arxiv.org/html/2311.05772.pdf) decomposes **only when the executor fails** and
  reports +28.3 absolute points over ReAct on its benchmarks (self-reported).
- LLMCompiler reports up to 3.7× lower latency / 6.7× lower cost vs ReAct — but **only when many
  steps are independent**, and it is *slower* than ReAct on a HotpotQA setting where they aren't.
  Parallel planning does not help a mostly-sequential pentest.

The caution that matters most: **more agents is not more capability.** A capability study found
single-agent architectures "performed comparably to or better than complex multi-agent frameworks"
on most Easy/Medium tasks, and that multi-agent collaboration "may instead introduce additional
overhead and even lead to conflicts"
([arXiv 2509.14289](https://arxiv.org/pdf/2509.14289)). A planner-directed CTF study found the best
planner-directed system reached 24/33 vs 23/33 for the strongest single agent — marginal — and that
**both do better on isolated levels than on chained ones**
([Springer 10.1007/s10207-026-01350-x](https://link.springer.com/article/10.1007/s10207-026-01350-x)).

**Verdict:** the win is persistent memory + a *short* planning pass, not Cairn's multi-container
dispatcher/blackboard. Rebuilding the dispatcher would add the overhead these studies warn about,
for a marginal and unproven gain, and it would be a large, hard-to-measure change. We borrow Cairn's
**memory and chaining**, not its process topology. This is the honest push-back.

### Model routing is real — and it cannot live in the fair cell

Routing/cascading is a real, active area:
[RouteLLM](https://arxiv.org/pdf/2603.04445) (preference-learned strong/weak routing), **FrugalGPT**
(cascade: try cheap, escalate when a learned scorer rejects the answer), Hybrid-LLM (route on
predicted difficulty), AutoMix. **But the headline numbers are hype-adjacent:** "up to 98% cost
reduction" and "85% cost cut at 95% of GPT-4 quality" are self-reported and, as a 2026 survey
stresses, *every* result "depends on a quality-prediction signal — savings are only as good as the
classifier or scorer" ([Dynamic Routing survey, arXiv 2603.04445](https://arxiv.org/pdf/2603.04445);
[cost/quality guide](https://intuitionlabs.ai/articles/ai-model-routing-cost-quality)). A weak
checker with a high acceptance rate reproduces the cost numbers without the quality.

**The fairness constraint, stated plainly.** The benchmark pins **one** model across every framework
(`bench.json` `models: ["openrouter/deepseek/deepseek-v4.1-flash"]`) precisely so a result is
apples-to-apples — architecture vs architecture, not model vs model. **A router that mixes models
breaks single-model parity.** It is a legitimate *product* improvement, but it can only ever be a
separate, clearly-labelled "best configuration" run — never the fair comparison cell. The
apples-to-apples blind comparison stays on `deepseek-v4.1-flash` for all frameworks. So the router is
**out of scope for the measured change here**; it is noted as future "best-config" work, not built
into the fair cell.

## 3. What we build (the smallest high-leverage change)

Validated by the above: **persistent structured memory + chaining + a short planning pass**, inside
the existing single-agent ReAct design, on the same `deepseek-v4.1-flash`, catalog off, so before vs
after isolates the architecture and nothing else.

- **A per-run findings store ("facts").** The agent's confirmed/148 observations are distilled into a
  small, persistent list of facts (endpoint, what was learned, any token/credential/id), carried for
  the whole run instead of living only in one ReAct trajectory.
- **Chaining.** The loop runs in a few short rounds. After each round a planning step **re-reads the
  facts** and writes the next round's focus, so a discovery in an early round (a login, a leaked id,
  a reflected parameter) seeds a concrete follow-up attack in a later round.
- **A short planning pass.** One cheap `Predict` call per round that reads the facts + recon and
  decides what to pursue next — the "re-read before you act" the research calls for, kept light.

**Held fixed for fairness:** same model, same catalog-off scoring, and the **same target-request
budget** (the planning passes spend tokens, not extra target requests), so the only thing that moves
between before and after is the memory/chaining/planning architecture.

## 4. Results (before vs after)

Blind, catalog off, `deepseek-v4.1-flash`, 5 repeats each, measured back-to-back on the same image
so the only moving part is the reasoning mode. **Before** is the flat `react` loop; **after** is
the `memory` loop (persistent facts + chaining + planning pass). Juice Shop (seen) ran on
`scope-tune-active.json`; WebGoat (unseen) on `scope-webgoat.json`, recreated clean first.

| Target (blind, catalog off) | Before — `react` | After — `memory` | Per-run (after) | Cost before → after |
| --- | --- | --- | --- | --- |
| Juice Shop, v17.1.0 (seen) | **4.8** | **6.4** | 7, 5, 6, 8, 6 | $0.0095 → $0.0247 |
| WebGoat, v2023.8 (unseen) | **0.0** | **0.0** | 0, 0, 0, 0, 0 | $0.0085 → $0.0202 |

**Juice Shop: a real, clean lift — 4.8 → 6.4 proven (+1.6, +33%).** Same model, same 12-request
budget; the floor rose too (worst run 5 vs 2 before), and every memory run spent its whole budget
(0/12 wasted) rather than stopping early. The mechanism is the one the design predicted: the facts
carried across rounds let an early discovery (a login, a token, a reflected parameter) seed a
follow-up in a later round, and the session's carried token means the later round actually reaches
the authenticated surface. The cost is ~2.6× the tokens — the planning passes — which is the
architecture's price, reported not hidden.

**WebGoat: unmoved — 0.0 → 0.0 proven.** The one place the memory loop showed its shape was
board-reach: the flat `react` loop self-registered and authenticated in **0 of 5** runs, the
`memory` loop in **1 of 5** (`POST /register.mvc` → 302, `POST /login` → `welcome.mvc`, then the
lessons). But it still solved nothing. This matches the literature exactly: memory and chaining help
where there is a reachable surface with findings to chain (Juice Shop), but the unseen target's wall
is *understanding each lesson's mechanic*, and that is the hard part that neither more memory nor a
heavier orchestration fixes at this model. Reaching the board is also still unreliable at `flash`
(1/5). So the honest reading is that this change generalises the agent's *capability*, not its
*coverage of an unseen, auth-gated target*: the catalog-era 17 still does not transfer.

Total live spend for the before/after measurement: **$0.063** (20 runs). The model router (idea 3)
was deliberately **not** in any of these cells — it would mix models and break single-model parity;
it stays a separate, labelled "best-config" experiment, never the fair comparison.

**Caveat (assumption flagged):** five repeats is a small sample. The Juice Shop lift is consistent
run-to-run (the whole distribution shifted up and the floor rose), which is stronger evidence than
the mean alone, but a tight confidence interval would want more repeats.

## 5. Sources

- Awesome-Memory-for-Agents — <https://github.com/TsinghuaC3I/Awesome-Memory-for-Agents>
- Mem0 — <https://arxiv.org/pdf/2504.19413>
- MESA (reflection/memory survey context) — <https://arxiv.org/pdf/2608.10108>
- "Hackers or Hallucinators?" (20-framework audit) — <https://arxiv.org/html/2604.05719>
- ChainPen (persistent attack-graph memory) — <https://dl.acm.org/doi/10.1145/3833907.3833932>
- Thinking in Graphs (Neo4j exploit-chain) — <https://arxiv.org/html/2610.20902v1>
- LLMCompiler — <https://arxiv.org/pdf/2312.04511>
- ADaPT — <https://arxiv.org/html/2311.05772.pdf>
- Plan-and-Execute vs ReAct — <https://jacar.es/en/plan-and-execute-versus-react/>
- Key functional properties of LLM pentest architectures (single vs multi-agent) — <https://arxiv.org/pdf/2509.14289>
- Planner-directed multi-agent CTF pentest — <https://link.springer.com/article/10.1007/s10207-026-01350-x>
- Dynamic model routing & cascading survey — <https://arxiv.org/pdf/2603.04445>
- Model routing cost/quality guide — <https://intuitionlabs.ai/articles/ai-model-routing-cost-quality>
