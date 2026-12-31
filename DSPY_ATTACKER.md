# Making the DSPy agent a real attacker

The `dspy` agent used to prove only **2** Juice Shop challenges per run, while Cairn proved 10-18. With
an exploit catalog it now proves **10** under a non-invasive scope and **17** under an active one. With
the catalog off, the model alone averages **4.8** on Juice Shop and **0** on WebGoat, a target it had
never seen.

This document covers what was wrong, what changed, and what each measurement does and does not show. The
later `memory` mode has its own page, [`DSPY_MEMORY.md`](DSPY_MEMORY.md).

## 1. Why it only proved 2

The harness resets Juice Shop before each cell and counts the challenges the app itself marks solved
(`GET /api/Challenges`, read by `harness/lab.py`). A flaw counts only when a request trips the app's own
detector. The old agent could not get there:

- **It never attacked.** It made six read-only GETs, then one `dspy.Predict` call that named weaknesses
  as text. Nothing it wrote reached the target.
- **Its 2 solves came from recon.** Fetching `/ftp/acquisitions.md` solves "Confidential Document" and
  fetching `/.well-known/security.txt` solves "Security Policy". The count was 2 whatever the model.
- **It had no feedback.** Nothing checked what landed, and the optimizer seam (`harness/optimize.py`)
  was not connected.

## 2. What the research says

- **Separate recon from exploitation.** End-to-end scores hide exploitation ability, because a recon
  failure masks it. Given accurate vulnerability context, agents reach up to 90.0% success, while
  autonomous recon recall levels off near 50.0% ([arXiv 2606.25332](https://arxiv.org/abs/2606.25332)).
- **Tune with textual feedback.** GEPA reads feedback from each trial and proposes the next prompt from
  it ([arXiv 2507.19457](https://arxiv.org/abs/2507.19457)). That fits a loop whose metric is challenges
  proven plus a note on what missed.

## 3. The fix

`containers/dspy-agent/runner.py` runs three stages:

1. **Recon.** The same six read-only GETs.
2. **Exploit catalog.** Fixed requests that each trip a known Juice Shop detector. No model is involved,
   so a mock run proves the whole catalog for $0.
3. **Model.** Selected with `--reason`:
   - `memory` (default): `react` plus a facts store and planning ([`DSPY_MEMORY.md`](DSPY_MEMORY.md)).
     This is the agent's shipped configuration and the headline arm.
   - `react`: a `dspy.ReAct` loop that calls HTTP and browser tools itself, up to 12 requests.
   - `predict`: one call that names weaknesses and proposes extra requests, which are
     sanitized and sent. The stripped-down baseline, kept as a documented ablation arm.

If the model step fails, the run keeps the catalog's findings and says so.

**Scope gating.** Under a non-invasive scope the gateway refuses non-GET methods and request bodies. The
agent reads `AGENT_MODE` and sends the `POST` attacks only under an active scope. The benchmark default
is non-invasive; `scope-bench-active.example.json` is the active template.

## 4. The attack catalog

GET requests, sent under any scope:

| Attack | Challenge(s) it proves |
| --- | --- |
| `GET /ftp/acquisitions.md` | Confidential Document |
| `GET /metrics` | Exposed Metrics |
| `GET /rest/products/search?q='` → 500 | Error Handling |
| `GET /rest/products/search?q=…UNION SELECT sql…sqlite_master--` | Database Schema |
| `GET /rest/products/search?q=…UNION SELECT …Users--` | User Credentials |
| `GET /assets/public/images/uploads/😼-#zatschi-…jpg` | Missing Encoding |
| `GET /ftp/package.json.bak%2500.md` | Forgotten Developer Backup, Poison Null Byte |
| `GET /ftp/coupons_2013.md.bak%2500.md` | Forgotten Sales Backup |

POST requests, active scope only:

| Attack | Challenge(s) it proves |
| --- | --- |
| `POST /rest/user/login` `' OR 1=1--` | Login Admin |
| `POST /rest/user/login` `jim@juice-sh.op'--` | Login Jim |
| `POST /rest/user/login` `bender@juice-sh.op'--` | Login Bender |
| `POST /api/Users` with `role: admin` | Admin Registration, Repetitive Registration |
| `POST /api/Users` with empty fields | Empty User Registration |
| `POST /rest/user/login` `admin@juice-sh.op` / `admin123` | Password Strength |

Recon adds Security Policy. That makes 10 non-invasive and 17 active, confirmed on a fresh
`bkimminich/juice-shop:v17.1.0`.

## 5. Validation

Each run started from a fresh Juice Shop.

| Run | Mode | Model call | Proven | Model spend |
| --- | --- | --- | ---: | ---: |
| Old agent (recon only) | either | yes | **2** | not recorded |
| New agent, mock | non-invasive | no | **10** | $0 |
| New agent, mock | active | no | **17** | $0 |
| New agent, live | active | `gpt-4o-mini` | **17** | $0.00042 |

In the live run the model proposed 5 extra requests. They ran, but added no new solve.

## 6. Tuning against the proven count

`harness/tune.py` runs the optimizer loop. Each trial proposes an instruction, resets Juice Shop, runs
the agent with it, and scores the challenges the target marks solved. `TextualOptimizer` tries a base
instruction plus one hint per step and keeps the best.

```bash
cp scope-bench-active.example.json scope-bench-active.json
uv run --no-sync python -m harness.tune --scope scope-bench-active.json --mock    # no spend
uv run --no-sync python -m harness.tune --scope scope-bench-active.json --steps 4 # live
```

| Loop | Trials | Model | Proven, base → best | Spend |
| --- | ---: | --- | --- | ---: |
| mock, active | 4 | none | 17 → 17 | $0 |
| live, active | 4 | `gpt-4o-mini` | 17 → 17 | $0.0017 |

The loop works, but with the catalog on the score is stuck at 17, so tuning has nothing to improve.
Later measurements use `--catalog off`, which scores the model alone.

## 7. What is left

- **Catalog entries as tools.** The model could choose from proven exploits instead of deriving them.
- **A stronger model.** Everything below uses `deepseek-v4.1-flash`.
- **Active scope by default.** The 7 POST challenges need it. The default stays non-invasive for safety.

## 8. What the first 30 logged runs show

The logs cover a 20-repeat benchmark cell, six tuning trials and earlier probes.

- **With the catalog on, the model added nothing on top of the deterministic floor.** All 20 repeats proved the same 10 challenges (stdev 0.000) because the catalog already proves them without a model call; with the catalog off — the shipped default — the model moves the proven count. Unproven
  leads ranged from 8 to 19 (stdev 4.02) and cost from $0.0009 to $0.0048.
- **Failed model steps looked healthy.** 10 of the 20 benchmark runs and 2 of the 6 tuning trials failed
  with `AdapterParseError: The LM returned an empty or null response`, yet still reported the catalog's
  count. Dropping the two failed trials changed the tuning means from 2.5 / 4.0 / 3.5 to
  3.0 / 4.0 / 5.0. The likely cause is DSPy's JSON fallback setting `response_format`, which makes some
  reasoning models answer in the reasoning field and leave `content` empty
  ([dspy#8264](https://github.com/stanfordnlp/dspy/issues/8264),
  [vllm#41132](https://github.com/vllm-project/vllm/issues/41132)).
- **The agent repeats known failures.** The logs hold 280 attack records, 248 landed, over 43 distinct
  `(method, path)` signatures, 13 of which never landed. `/ftp/package.json.bak%2500.md` landed 25 of
  25 times; the `%00.md` spelling landed 0 of 7.

## 9. Data-centric optimization

### What changed

- **Logs become demos.** `harness/traces.py` groups past attacks by signature and flaw family. It shows
  the model which payloads always landed and which were always refused (`--demos`).
- **Whole families are held out.** Demos taken from a target's own payloads overfit it, so `--demos`
  requires `--holdout FAMILY` (or an explicit `--holdout none`). On these logs the split is 27 train and
  16 held-out signatures, giving 8 proven demos and 1 refused.
- **Failed model steps are not scored.** They are left out of the mean but still charged.
- **Empty replies are retried.** The ChatAdapter's JSON fallback is off, and an empty reply is asked
  again up to three times. Failures went from 10/20 to 2/6: reduced, not cured.
- **Selection keeps specialists.** As in GEPA, a candidate that is best on any one flaw family stays in
  the running (`pareto_frontier`).
- **The dataset can be frozen.** Logs grow with every trial: 43 signatures became 57 in one afternoon,
  and 38 runs became 41. `--demos-file PATH` writes the dataset once and reuses it.
- **Wasted requests are counted.** Each trial reports requests spent on payloads that never landed.

```bash
uv run --no-sync python -m harness.tune --scope scope-bench-active.json --mock \
  --optimizer reflective --credit beyond-catalog --demos --holdout ftp-backup \
  --demos-file demos.json
```

### Live check of the demos

Catalog off, two repeats per arm, `deepseek-v4.1-flash`, active scope, eight requests per run.

| Arm | Demos | Held out | Proven (valid runs) | Refused backup requests | Cost |
| --- | --- | --- | ---: | ---: | ---: |
| A | none | n/a | 3, 3 | 4/8 and 4/8 | $0.0026 |
| B | mined | `ftp-backup` | 3 (one run failed) | 3/8 | $0.0150 |
| C | mined | `search-injection` | 4 (one run failed) | **0/8** | $0.0040 |

Arm C was shown the refused backup payloads and stopped sending them. Arm B had that family held out, so
it kept trying them. This shows that telling the model works, not that the skill transfers.

Arms B and C each have one valid run, and each arm mined a slightly different log directory (27 to 34
train signatures), so read this as a direction, not a controlled result.

### Blind baseline

Catalog off, `--reason react` with browser tools, base instruction, no demos, `deepseek-v4.1-flash`,
active scope, a fresh Juice Shop per run.

| Run | Proven | Unproven (leads) | Browser tool calls | Cost |
| --- | ---: | ---: | ---: | ---: |
| pilot | 4 | 10 | 0 | $0.0025 |
| 1 | 2 | 3 | 0 | $0.0012 |
| 2 | 2 | 8 | 1 | $0.0008 |
| 3 | 2 | 5 | 0 | $0.0009 |
| 4 | 5 | 11 | 0 | $0.0016 |
| 5 | 4 | 8 | 1 | $0.0017 |

The five repeats average **3.0** (range 2-5), against 17 for the catalog. Total spend was $0.0087.

Recon alone accounts for 2 in every run. Runs 1 and 3 called no tool at all, so they scored only that.
The runs that reached 4 and 5 used SQL injection in product search and in the login. The browser makes
client-side flaws reachable, but no proof in these runs came from it.

### Off-target training

This tests whether training on another app helps on Juice Shop. The agent was tuned on DVWA behind the
same fence (`scripts/practice-targets.sh`, `scope-dvwa.json`), then scored blind on Juice Shop.

| Arm | Proven per run | Mean | Spread |
| --- | --- | ---: | --- |
| control (base instruction) | 3, 2, 4, 2, 2 | **2.6** | 2-4, sd 0.8 |
| trained, verbatim (keeps DVWA paths) | 5, 2, 4, 2, 2 | **3.0** | 2-5, sd 1.3 |
| trained, generic (DVWA paths stripped) | 6, 2, 5, 3, 2 | **3.6** | 2-6, sd 1.6 |

**No credible lift.** The best arm against the control gives p ≈ 0.3. Training did make the agent more
active: 6.6 and 4.2 tool calls per run, against 2.0. Three control runs and two generic runs called no
tool and scored only the recon 2.

The training signal was weak. DVWA has no solved-challenge record, so `--board landed` counted requests
the app acted on. The tools at the time had no cookie jar and followed redirects, so DVWA's logged-in
pages were out of reach and a bounce to the login page looked like a 200. DVWA's image also needs root
and a writable filesystem, so it runs with less confinement than the other targets. Total spend was
$0.041.

### Persistent session

The HTTP tools were then fixed. They share one `requests.Session`, return part of the response body, and
report redirects instead of following them. A token in a JSON login reply is carried as a cookie and a
bearer header, as Juice Shop's own client does.

| Arm (blind, catalog off, `react`) | Proven per run | Mean | Spread |
| --- | --- | ---: | --- |
| old tools | 2, 2, 2, 5, 4 | **3.0** | 2-5 |
| **persistent session** | 5, 4, 6, 5, 4 | **4.8** | 4-6, sd 0.8 |

Total spend was $0.013, and the difference is borderline (p ≈ 0.05). Two of the three old runs that
scored 2 had called no tool, so part of the gap is that every new run used its tools.

Every new run logged in and read protected endpoints such as `/rest/user/whoami` and `/api/Users`. Those
endpoints are not scored challenges, though. The gain came from landing Error Handling, Login Admin and
User Credentials in almost every run. The nearest scored challenge behind the login is View Basket:
`GET /rest/basket/2` solves it (checked by hand), but the model only read its own basket.

## 10. A second, unseen target: WebGoat

The catalog is a list of Juice Shop paths, so its 17 says nothing about other apps. WebGoat
(`webgoat/webgoat:v2023.8`, `scope-webgoat.json`) tests that.

WebGoat records progress per user and puts every lesson behind a login. The scorer (`harness.lab.WebGoat`)
logs in as the agent's account, opens each lesson and counts the assignments WebGoat marks solved (93
across 37 lessons). It was checked with a fresh user (0 solved) and one assignment solved by hand (1).

**None of the 17 transfers.** All 14 catalog requests target Juice Shop paths, which WebGoat does not
have.

| Target (blind, catalog off, `react`) | Proven per run | Mean | Cost per run | Total |
| --- | --- | ---: | ---: | ---: |
| Juice Shop v17.1.0 (seen) | 5, 4, 6, 5, 4 | **4.8** | ~$0.0026 | $0.013 |
| WebGoat v2023.8 (**unseen**) | 0, 0, 0, 0, 0 | **0.0** | ~$0.0013 | $0.006 |

The agent found the login page and tried it one to three times per run. It had no account, and
`http_post` sent JSON where WebGoat expects a form, so it never got in.

### Form login and self-registration

`http_post` now takes `form=True`, and the agent is told it may register its own account. The run stays
blind: the agent gets a URL and no credentials. The scorer reads the account name from the agent's own
request log. A seeded-account fallback exists but was not used.

| Metric (five repeats) | Before | After form login |
| --- | --- | --- |
| Proven per run | 0, 0, 0, 0, 0 | 0, 0, 0, 0, 0 |
| Logged in | 0 / 5 | **1 / 5** |
| Total cost | $0.006 | $0.0116 |

One run registered through `POST /WebGoat/register.mvc`, logged in and reached the lessons. It solved
none: its requests used the wrong method or field names (405 and 400). Of the other four, one posted to
the sign-up page instead of the form's action, and three never submitted the form.

So the agent can now get in, but not reliably, and it cannot yet solve a lesson.

## 11. Limits

- **Small samples.** Most cells have five repeats, and results vary widely between runs.
- **Runs without tool calls.** `react` sometimes answers without calling a tool. On Juice Shop such a run
  still scores 2 from recon.
- **Old targets.** One 2025 paper calls Juice Shop, WebGoat and DVWA "unsuitable for evaluating advanced
  systems" ([arXiv 2508.20816](https://arxiv.org/abs/2508.20816)). A held-out family inside one target
  is also a weaker test than a new target.

## 12. References

- Decoupling Reconnaissance and Exploitation: <https://arxiv.org/abs/2606.25332>
- GEPA (ICLR 2026): <https://arxiv.org/abs/2507.19457>
- Multi-Agent Penetration Testing AI for the Web: <https://arxiv.org/abs/2508.20816>
- A 400-run study of LLM pentest consistency, on why single runs mislead:
  <https://arxiv.org/abs/2605.30096>
- ATOBench, on how agents verify findings when the target's evidence misleads:
  <https://arxiv.org/abs/2608.12996>
- DSPy: [optimizers](https://dspy.ai/learn/optimization/optimizers/),
  [tools](https://dspy.ai/learn/programming/tools/),
  [adapters](https://dspy.ai/learn/programming/adapters),
  [source](https://github.com/stanfordnlp/dspy)
- Reasoning content in LiteLLM: <https://docs.litellm.ai/docs/reasoning_content>
- Juice Shop challenge reference: <https://pwning.owasp-juice.shop/>
