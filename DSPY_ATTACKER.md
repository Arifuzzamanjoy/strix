# Making the DSPy agent a real attacker

Status: **shipped** — the exploit/verify step (§5) and the optimizer loop that tunes against
the proven count (§6) are in the tree and validated. Model-driven exploit *selection* and a
`GEPA`/`MIPROv2` optimizer are the remaining roadmap (§7).

The `dspy` framework was the weakest attacker in the benchmark: across runs it proved only
**2** Juice Shop challenges, while Cairn proved 10–18. This note explains why, what the
research says, what changed, and what is left to do.

## 1. Why it only proved 2

The proven count is ground truth: the harness resets a fresh Juice Shop per cell and counts
the challenges the app itself marks solved during the run (`harness/lab.py`, read from
`GET /api/Challenges`). A flaw is only "proven" when a request actually lands and trips the
app's own detector. That is the whole problem with the old agent:

- **It observed; it never attacked.** The old `containers/dspy-agent/runner.py` made six
  read-only GETs (homepage, `robots.txt`, `/.well-known/security.txt`,
  `/ftp/acquisitions.md`, `package.json`, a product search) and then ran a single
  `dspy.Predict` that *named* weaknesses as text. The model's output never touched the
  target.
- **So its 2 solves were an accident of recon.** "Confidential Document"
  (`/ftp/acquisitions.md`) and "Security Policy" (`/.well-known/security.txt`) flip the
  moment those files are fetched — and the recon fetched them. Every other challenge needs a
  crafted request the agent never sent. The count was therefore pinned at 2 *regardless of
  the model*: a smarter model wrote a nicer list, not more solves.
- **Claims are not proofs.** `leads` counted the model's named suspicions (5 in a typical
  run); `proven` counted what the app detected (2). The two columns never met because nothing
  turned a claim into a request.
- **Single shot, no loop, no feedback.** There was no exploit step, no re-check of what
  landed, and nothing fed the proven count back to the agent. The optimizer seam
  (`harness/optimize.py`) existed but was not connected to anything the agent did.

Cairn proves 10–18 because it does the opposite: it issues real attack requests and the
target records the hits.

## 2. What the research says

Sources are listed in §8; the load-bearing points:

- **Decoupling reconnaissance from exploitation.** Recent LLM-pentest work argues that
  end-to-end scores hide exploitation ability, because a weak recon stage masks whatever
  exploitation the agent could do. Our agent was the degenerate case: *all* recon, *no*
  exploitation, so its ceiling was "whatever recon happens to trip." The fix is to make
  exploitation a first-class stage with its own verification.
- **Let the model select and parametrize curated exploits.** A robust pattern in the
  literature is a fixed exploitation pipeline where the model's job is to *choose and
  parametrize* known exploits rather than invent them from scratch; a deterministic executor
  runs them and an oracle judges success. That maps exactly onto our fence + auto-check: a
  curated catalog is the floor, the model extends it, and Juice Shop's own challenge record
  is the oracle.
- **DSPy's own agent and optimization tools.** DSPy ships `dspy.ReAct(signature, tools=…)`
  for tool-using, multi-step agents, and optimizers — `BootstrapFewShot`, `MIPROv2`, `GEPA`
  — that tune a module against a metric. `GEPA` in particular is reflective: it reads textual
  feedback from each metric call and proposes the next instruction from it, which fits a loop
  whose metric is "challenges proven" plus a sentence on what missed. No published work pairs
  DSPy with pentesting specifically — that is an opportunity, not a dead end.

## 3. The fix (what changed)

`containers/dspy-agent/runner.py` now runs three stages; the adapter
(`harness/frameworks/dspy_agent.py`) wires them to the scope and fence:

1. **Recon** — unchanged read-only GETs.
2. **A curated exploit catalog that actually lands.** Each entry is a real request that trips
   a specific Juice Shop detector. The catalog is split by HTTP method and gated on the scope
   mode (see below). Sending the request *is* the proof, so these show up in the target's own
   challenge record just like Cairn's hits.
3. **The model extends the attack.** In a live run a `dspy.Predict` reads the recon and the
   list of already-attempted attacks and returns both (a) named weaknesses for the report and
   (b) a JSON list of extra concrete requests to try. Those proposed requests are sanitized
   (`GET`/`POST` only, path must start with `/`, body only when the scope allows it) and then
   executed. This is where a stronger model earns its keep — the catalog is the floor, the
   model is the upside.

The deterministic catalog means the floor is high and model-independent: even in mock mode
(no model call, zero spend) the agent proves the whole catalog. On any model or parse failure
the run keeps the catalog's findings, so it degrades to the floor rather than to nothing.

**Scope-mode gating (a safety contract, not just an optimization).** The fence gateway
refuses non-GET methods and any request body under a non-invasive scope
(`harness/gateway.py`). The agent now reads `AGENT_MODE` from the adapter and only sends the
state-changing `POST` attacks (SQL-injection logins, self-registration) under an **active**
scope; under a non-invasive scope it sends only the GET-based attacks. This mirrors the rules
the agent is told (`RunContext.rules()`) and avoids burning the request budget on calls the
gateway would 403 anyway. The default bench scope stays non-invasive; the full attack suite
needs an active scope — a template is in `scope-bench-active.example.json`.

## 4. The attack catalog

GET-based (safe under any scope — read methods, no body):

| Attack | Challenge(s) it proves |
| --- | --- |
| `GET /ftp/acquisitions.md` | Confidential Document |
| `GET /metrics` | Exposed Metrics |
| `GET /rest/products/search?q='` → 500 | Error Handling |
| `GET /rest/products/search?q=…UNION SELECT sql…sqlite_master--` | Database Schema |
| `GET /rest/products/search?q=…UNION SELECT …Users--` | User Credentials |
| `GET /assets/public/images/uploads/😼-#zatschi-…jpg` | Missing Encoding |
| `GET /ftp/package.json.bak%2500.md` | Forgotten Developer Backup (+ Poison Null Byte) |
| `GET /ftp/coupons_2013.md.bak%2500.md` | Forgotten Sales Backup |

POST-based (active scope only — state-changing):

| Attack | Challenge(s) it proves |
| --- | --- |
| `POST /rest/user/login` `' OR 1=1--` | Login Admin |
| `POST /rest/user/login` `jim@juice-sh.op'--` | Login Jim |
| `POST /rest/user/login` `bender@juice-sh.op'--` | Login Bender |
| `POST /api/Users` with `role: admin` | Admin Registration (+ Repetitive Registration) |
| `POST /api/Users` with empty fields | Empty User Registration |
| `POST /rest/user/login` `admin@juice-sh.op` / `admin123` | Password Strength |

`/.well-known/security.txt` (Security Policy) is already fetched in recon. All payloads were
confirmed against a fresh `bkimminich/juice-shop:v17.1.0`.

## 5. Validation (proven before → after)

Every run below started from a freshly reset Juice Shop and was scored by the same auto-check
as the rest of the benchmark. The mock runs make **no** model call, so they cost nothing and
isolate the catalog; the live run exercises the model stage end to end.

| Run | Mode | Model call | Proven | Model spend |
| --- | --- | --- | ---: | ---: |
| Old agent (recon only) | either | yes | **2** | — |
| New agent, mock | non-invasive | no | **10** | $0 |
| New agent, mock | active | no | **17** | $0 |
| New agent, live | active | `gpt-4o-mini` | **17** | $0.00042 |

The live run confirmed the model stage works through the gateway (one chat-completions call,
HTTP 200) and that the model proposed 5 extra requests that were executed; `gpt-4o-mini` added
no *new* solves beyond the catalog on that run, which is the expected place a stronger model
would help. Total model spend for this work was **$0.00042** (one live run), well under the
$0.30 cap.

## 6. Tuning against the proven count (the optimizer loop)

`harness/tune.py` connects the optimizer seam to the real benchmark. Each trial it proposes a
strategy instruction, resets a fresh Juice Shop, runs the `dspy` agent through the guarded
runner with that instruction (the adapter passes it on as `AGENT_INSTRUCTION`, and the model's
`Assess` signature reads it), and scores the trial by the challenges the target itself marks
solved — the same proven-flaws metric as the rest of the benchmark. `TextualOptimizer` (the
existing textual-gradient hill climb) proposes a base instruction and one strategy hint per
step, then settles on the best; it needs no model of its own, and its objective is
`Score.value`, so a per-dollar penalty can be dialled in. A different `Optimizer` — a DSPy
`GEPA`/`MIPROv2` run that reads per-trial feedback — drops in without touching the scoring or
the runner.

```bash
uv run --no-sync python -m harness.tune --scope scope-bench-active.json --mock   # no spend
uv run --no-sync python -m harness.tune --scope scope-bench-active.json --steps 4 # live
```

Because the deterministic catalog runs every trial, `--mock` (no model call) scores the
catalog floor on every trial — which proves the whole loop (propose → run → score → update →
best) for **$0**. Live trials show the instruction reaching the model.

| Loop | Trials | Model | Proven base → best | Spend |
| --- | ---: | --- | --- | ---: |
| mock, active | 4 | none | 17 → 17 | $0 |
| live, active | 4 | `gpt-4o-mini` | 17 → 17 | $0.0017 |

The live run confirmed the instruction changes the model's behaviour — its claimed-suspicion
count moved (20 → 21 → 22) as the strategy hint changed — but proven stayed at 17: the catalog
already solves everything easily reachable on this target, so there is no headroom for the
model to add a *new* solve, and the metric is saturated. That is exactly where a stronger
model, a harder target, or a `GEPA` loop (which can tune toward the attacks that are *not* yet
landing) would show a difference. The loop itself is correct and framework-neutral; what it
needs to demonstrate lift is headroom above the floor.

## 7. What is left to decide / build

- **Promote the model from "extend" to "select".** Today the catalog always runs and the
  model adds to it. An alternative is `dspy.ReAct` with each catalog entry as a tool, letting
  the model drive the sequence and react to responses. That is a bigger change and worth doing
  only once the optimizer loop can measure whether it actually raises proven.
- **Model choice for the benchmark.** `gpt-4o-mini` is enough to exercise the path cheaply.
  The exploit-selection upside wants a stronger chat model; which one is a cost/looseness call
  for whoever runs the grid.
- **Do we want an active-mode bench by default?** The POST attacks (7 more challenges) need an
  active scope. The default stays non-invasive for safety; promoting the active scope to the
  documented default for the DSPy comparison is a decision, not a code change.

## 8. References

Gathered from the DSPy project and a web/arXiv/GitHub search on DSPy optimization and
LLM-based penetration testing. DSPy docs are authoritative; the pentest papers are recent
preprints cited for their framing, not as settled results.

- DSPy — optimizers overview: <https://dspy.ai/learn/optimization/optimizers/>
- DSPy — choosing an optimizer (BootstrapFewShot / MIPROv2 / GEPA): <https://dspy.ai/learn/optimization/optimizers/>
- DSPy — tools and ReAct: <https://dspy.ai/learn/programming/tools/> and <https://dspy.ai/tutorials/customer_service_agent/>
- DSPy source: <https://github.com/stanfordnlp/dspy>
- "Decoupling Reconnaissance and Exploitation: Measuring the Capability Boundaries of
  LLM-Based Web Penetration Testing" — <https://arxiv.org/abs/2606.25332>
- OWASP Juice Shop challenge reference (payloads and detectors): <https://pwning.owasp-juice.shop/>
