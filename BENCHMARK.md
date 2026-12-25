# Benchmark: Strix, Cairn and DSPy across models

This reproduces the framework/model comparison from a fresh machine in a few commands.
It runs each framework and model against a local, deliberately-vulnerable target
(OWASP Juice Shop) behind the harness fence, under identical caps, and writes a results
table. Everything runs locally; the only outbound calls are to your chosen LLM via
OpenRouter.

> The harness itself (fence, scope, gateway, adapters) is documented in
> [`harness/README.md`](harness/README.md). This page is the end-to-end quickstart.

## 1. Prerequisites

- **OS:** Linux with a Docker daemon you control as root (v28+). A real VM, not a
  container — the fence needs Docker's bridge networking with iptables. See the
  "Rented hosts" section of `harness/README.md`.
- **Docker** running, plus the ability to pull images.
- **Python 3.12+** and **[uv](https://docs.astral.sh/uv/)** on `PATH`.
- **Disk/RAM:** ~2 GB free RAM per run (the sandbox default); ~10 GB disk for Strix.
  Cairn's official worker image is ~7 GB (≈35 GB while unpacking); the **slim worker
  image** below is ~0.5 GB and enough for the benchmark.
- An **OpenRouter API key** with a little credit (the two cheap default models cost a
  few cents per Cairn run; Strix runs cost more — see the cost note at the end).

## 2. Clone and install

```bash
git clone https://github.com/Arifuzzamanjoy/strix.git
cd strix
# The benchmark harness lives on its own branch until it is merged into the default branch;
# a plain clone of the default branch does not include it. Check the branch out first:
git checkout bench/fair-scoring-dec26
uv sync                       # install Python deps
```

## 3. Configure the key (never commit it)

```bash
cp example.env .env           # then edit .env
# .env must contain:
#   STRIX_LLM=openrouter/deepseek/deepseek-v4.1-flash
#   LLM_API_KEY=<your OpenRouter key>
```

`.env` is git-ignored. The key is read only from `.env` (or the shell); it is never
printed or committed.

## 4. Build the target and the framework images

Start the local target (deliberately vulnerable — run only on a trusted, non-exposed host):

```bash
make juice-shop               # or: bash scripts/juice-shop.sh
```

Cairn is a separate AGPL project and is not bundled. Fetch its source and either pull
its official worker image or build the slim one used for the benchmark:

```bash
bash setup.sh --with-cairn    # fetches Cairn source (+ its 7 GB worker image)
```

If Cairn's source is already on the machine, skip the download and point the runner at
it with `export CAIRN_DIR=/path/to/.cairn` (the directory that contains `cairn/`).

To use the **slim worker image** instead of the 7 GB one, build it once and point the
benchmark config's `cairn_image` at it (a minimal node + `pi` image is enough):

```bash
# example: a ~0.5 GB image with the pi CLI the Cairn worker runs
docker build -t cairn-worker-lite:pi -f containers/cairn-worker-lite.Dockerfile containers/
# then set "cairn_image": "cairn-worker-lite:pi" in bench.json
```

DSPy is a built-in framework (a small pentest agent authored on DSPy); its agent runs from a
prebuilt image on the fence, like Cairn's worker. Build it once before running a `dspy` cell:

```bash
make dspy-image               # docker build -t strix-dspy-agent -f containers/dspy-agent.Dockerfile containers/
```

The image is ~0.25 GB (Python, DSPy and `requests`). Strix needs no image step — it runs from
this repo — and the `dspy` adapter refuses to start with a clear message if its image is absent.

Confirm the fence holds before any real run:

```bash
uv run --no-sync python -m harness verify-fence
```

## 5. Configure the benchmark

```bash
cp bench.example.json bench.json
cp scope-bench.example.json scope-bench.json
```

`bench.json` lists what to run:

| Key | Meaning |
|---|---|
| `target` | URL of the target (the lab host, e.g. `http://juice.test:3001`) |
| `scope` | scope file with the caps (budget, time, requests) applied to every run |
| `frameworks` | which to run, in order (cheapest first), e.g. `["cairn", "strix"]`; `dspy` is also available once its image is built (§4) |
| `models` | OpenRouter model ids, e.g. `openrouter/deepseek/deepseek-v4.1-flash` |
| `repeats` | how many times to run each framework×model cell |
| `cairn_image` | Docker image for the Cairn worker (slim image id) |
| `budget_usd` | hard spend ceiling across all runs |
| `margin_usd` | held back from the budget to absorb OpenRouter's usage-meter lag |
| `min_cell_usd` | smallest budget worth starting a cell with; below it the grid stops (default `0.02`) |
| `fresh_target` | reset to a brand-new Juice Shop before each cell and auto-count solved challenges (default `true` in the example; see §7) |

`scope-bench.json` holds the per-run caps (`max_budget_usd`, `max_hours_per_run`,
`max_requests`, `memory`, …) and maps the lab host to the local target via
`lab_upstreams`.

To run just DSPy (after building its image in §4), point `bench.json` at it with a chat
model — DSPy's model calls go through the gateway's LLM route and it forces Chat Completions,
so a reasoning model that returns an empty message can't be parsed (§7):

```json
{
  "target": "http://juice.test:3001",
  "scope": "scope-bench.json",
  "frameworks": ["dspy"],
  "models": ["openrouter/openai/gpt-4o-mini"],
  "repeats": 1,
  "fresh_target": true
}
```

Then `make bench` runs the cell with the auto-check on, so its Proven column is filled from
the target itself (see §7).

## 6. Run

```bash
make bench-dry                # checks limits only, no runs, no spend
make bench                    # runs the grid
```

Before each run the benchmark reads the OpenRouter key's real spend and caps that run's
model budget at whatever the grid has left (`budget_usd - margin_usd - spent`), never
above the scope's own `max_budget_usd`. So a single run can't spend more than the grid
can still afford, and once too little is left it stops rather than starting another cell.
The total stays within `budget_usd` even though the usage meter lags, give or take one
model call's worth from the last run's own soft cap.

## 7. Results

Each cell writes a normal run folder under `pentest_runs/<timestamp>-<framework>-<id>/`
(`penetration_test_report.md`, `vulnerabilities.json`/`findings.sarif`, `result.json`,
`report.pdf`). For Cairn, the worker's own write-up and raw evidence files are copied out
of the container into `cairn-container/` before it is torn down (both the default output
dirs and any path the worker names in its findings, e.g. a report it left under `/tmp`).

The benchmark itself writes `pentest_runs/benchmark-<timestamp>/`:

- `RESULTS.md` — a client-readable table (columns below).
- `results.csv` and `results.json` — the same summary table for your own analysis (spreadsheet or code).
- `rows.jsonl` — one raw machine-readable record per run (all metrics and the solved challenge names, not just the summary).

The table columns are: **Framework**, **Model**, **Runs**, **Proven (mean)**,
**Proven (range)**, **Of which page-visit (mean)**, **Unproven (mean)**,
**Model cost (mean USD)**, **Mode** and **Image**. Each row averages the repeats of one
framework×model cell; the per-run detail stays in `rows.jsonl`.

**Scoring.** Every column is automatic. **Unproven (mean)** is a coarse auto-count,
averaged over the cell's repeats: for Strix, SARIF items not marked "ruled out / no issue";
for Cairn, the findings it enumerates in its facts (it tends to record one summary fact
listing "(1) … (N)", so the count follows that, not the number of facts); for DSPy, the
number of weaknesses its module writes (or, if the model's reply can't be parsed, one note
per reachable path — see "DSPy specifics" below). Each adapter counts its own suspicions
into `result.json`; the benchmark no longer parses any framework's output itself. The
detailed findings live in each run's report — for Cairn, in the write-up copied to
`cairn-container/`.

**Proven (mean)** is filled by the target itself, not by hand, when `fresh_target` is on.
Juice Shop tracks which of its 107 built-in challenges have been solved and serves that
record at `GET /api/Challenges`. Before each cell the harness replaces the target with a
brand-new Juice Shop container (so nothing is solved to begin with — it prints
`fresh target: 0 solved`), runs the framework, then diffs the challenge record and counts the
ones that flipped to solved **during that run**. The app sets those flags itself when a real
attack lands, so the count can't be faked and the same rule applies to every framework and
model. **Of which page-visit (mean)** splits out the proven challenges the app marks solved
from a plain visit or static-file read rather than a crafted exploit, so a page visit is not
read as an exploit. The solved challenge names are saved to each `rows.jsonl` record, so a
person can still audit exactly which flaws were proven.

So the comparison is fair:

- **Repeats are averaged.** A single run is noisy — the same framework/model can prove a
  different number of challenges from one run to the next — so raise `repeats` and the table
  shows the mean with its min–max **range** instead of reading one run as a verdict. With
  `fresh_target` off, the proven columns are left blank for manual review (check each
  suspicion against `GET /api/Challenges` yourself).
- **The same caps for every cell.** The whole grid shares one scope, so every framework runs
  under the same model budget, request cap, time limit and **Mode**; each row records the mode
  and target **Image** it ran under, so the uniformity is auditable from the results alone.
- **The target isn't open to the world.** The benchmark Juice Shop binds to the bridge
  gateway, not `0.0.0.0`, so it answers the host scorer and the fenced attacker but not the
  VM's public IP, where outside traffic could otherwise solve challenges for free.
- **The attacker can't read the answer key.** The benchmark scopes exclude `/api/Challenges`,
  so a framework can't read the app's own list of intended challenges — the list the scorer
  diffs to count proven flaws; the scorer reads it directly, off the fenced gateway.

Resetting a fresh target per cell also means the `make juice-shop` container is recreated by
the benchmark, so you don't need to restart it between runs.

**DSPy specifics.** The `dspy` agent runs in three stages: read-only recon through the
gateway, then a curated catalog of exploit requests that actually land (so the target marks
its own challenges solved), then a DSPy module that names further weaknesses and proposes
extra requests, which are sanitized and executed. Its **Proven flaws** come from the same
auto-check as every framework — the target's own challenge record — so the catalog's hits
(SQL-injection reads, exposed metrics, backup files, and under an active scope the login and
registration attacks) show up no differently from Strix or Cairn. The catalog is
deterministic, so the proven count no longer depends on the model: a mock run (no model call,
no spend) already proves the whole catalog, and the model only adds to it. The full attack
suite needs an **active** scope — the state-changing `POST` attacks are skipped under a
non-invasive scope, which the gateway would refuse anyway (use `scope-bench-active.example.json`).
Because its model calls go through the gateway's LLM route, use a **chat** model: DSPy forces
Chat Completions, and a reasoning model that returns an empty message can't be parsed. On any
model or parse failure the agent keeps the catalog's findings, so a cell still reports and
proves. Against a fresh `juice-shop:v17.1.0` the catalog proves **10** challenges under a
non-invasive scope and **17** under an active scope (up from 2 for the old recon-only agent).
See [`DSPY_ATTACKER.md`](DSPY_ATTACKER.md) for the full write-up.

## Cost note

Spend depends entirely on the models. The default DeepSeek/Qwen models cost ~$0.006–0.01
per Cairn run and ~$0.05–0.15 per Strix run (Strix does more, and runs a small DeepSeek
approval judge on top). DSPy is the cheapest — it makes only a couple of small model calls
per run, well under a cent on `gpt-4o-mini`. Expensive models (e.g. GLM-5.3) cost much more
and can hit the per-run budget cap. Keep `budget_usd` conservative and watch `RESULTS.md`.
