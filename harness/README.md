# Guarded pentest runner

Runs a pen-testing framework (Strix, Cairn or a DSPy agent) against an approved
target, with the limits enforced outside the model. Which framework runs is resolved
through a small registry, so more can be added without touching the core (see
[Add a framework](#add-a-framework)). The top-level [../README.md](../README.md) is the
project overview; this page is the runner's internals.

## Set up from a fresh clone

You need Linux or WSL2, Docker 28 or newer, `git`, `curl`, `python3`, and about
8 GB of free disk.

On WSL2, either install Docker Engine inside the distro or turn on WSL integration
in Docker Desktop. Clone into the Linux file system (`~`), not `/mnt/c`.

```bash
git clone https://github.com/Arifuzzamanjoy/strix.git
cd strix
git checkout bench/dspy-attacker-memory   # the default branch has no DSPy agent yet
bash setup.sh            # asks for the OpenRouter key
uv run --no-sync python -m harness verify-fence
```

The model and key can also go in a `.env` file, which git ignores. It is read by
`check` and `run`, and a variable set in the shell wins over it:

```bash
install -m 600 example.env .env
nano .env                # fill in LLM_API_KEY
```

`setup.sh` keeps existing settings and can be run again. `bash setup.sh --check`
only reports.

## Rented hosts (Vast.ai, RunPod)

No GPU is needed: the model runs at OpenRouter. A small CPU instance is enough.

The host needs:

- A Docker daemon of its own, version 28 or newer, that you control as root. The
  runner creates networks and containers on it.
- Docker's normal bridge networking with iptables. That is what blocks the sandbox.
- 10 GB of free disk for Strix, or about 45 GB with Cairn. The DSPy agent's image adds
  about 1.5 GB.

That usually means a full VM, not a container. Most rented instances are containers:
there Docker is missing, or only a socket from the provider's host is passed in.
`setup.sh` tries to create an isolated network and stops if it cannot. Do not work
around that check. Without the fence, nothing keeps the agent off other systems.

- **Vast.ai:** pick an offer that gives a VM or Docker with root access. Clone this repository there and run `bash setup.sh`, then
  `verify-fence`.
- **RunPod:** standard pods are containers without Docker, so the fence cannot be
  built there.

Only trust a host after `verify-fence` reports that the fence holds.

## Run

1. Edit `scope.json`. Put in the agreed hosts, dates, hours and limits.
2. See what is missing and when a run would stop:

   ```bash
   uv run --no-sync python -m harness check
   ```

3. Run:

   ```bash
   uv run --no-sync python -m harness run --target https://app.example.com
   ```

   Add `--dry-run` to test the limits only, or `--framework <name>` to pick one (`strix`
   the default, `cairn` or `dspy`; the choices come from the registry). A framework whose
   licence is research-only is refused unless you also pass `--allow-noncommercial`.

Each run writes to `pentest_runs/<run>/`:

| File | Content |
|---|---|
| `report.pdf` | Measured facts first, then the model's findings |
| `result.json` | The same data, in one format for every framework |
| `requests.jsonl` | Every request sent, blocked or failed |
| `evidence.jsonl` | Every fact and finding in one record format (below) |
| `framework.log` | Raw framework output |

Exit codes: `0` finished, `2` refused, `3` cut short or failed.

`check` and `run` also ask OpenRouter how much the key may still spend, and refuse
when that is less than `max_budget_usd`. A key with a spend limit otherwise fails
on its first model call, and the run looks like a framework failure.

### Evidence records

Each line of `evidence.jsonl` has the same fields whatever produced it: `source`
(`gateway`, `passive:<lookup>` or the framework), `kind`, `title`, `command`,
`raw_output` (cut at 4000 characters), `timestamp`, `framework`, `model`, `run_id`,
`target`, `endpoint`, `method`, `severity`, `refs` and a stable `id`.

`kind` is `observed` for what the gateway or a lookup service recorded, and
`interpretation` for what a model concluded. Strix findings keep their CWE, CVSS,
confidence and PoC in `refs` and `command`.

### Compare runs

```bash
uv run --no-sync python -m harness compare pentest_runs/RUN_A pentest_runs/RUN_B \
    --out pentest_runs/comparison [--discovery pentest_runs/discovery-example.com/discovery.json]
```

This writes `comparison.md`, `.pdf` and `.json`. It has the runs side by side
(observed), every request the gateway saw per run (observed), and the findings grouped
across runs (interpretation). Each finding cell notes whether the gateway saw a
request to that endpoint in that run. A run that was cut short or reached nothing is
marked partial, and so is the whole comparison.

### Benchmark a grid of frameworks and models

To run many framework×model cells against one local target under identical caps and get
a results table, use the benchmark. It walks a grid from a config file, checks the key's
real spend before each run (holding back a margin for the usage-meter lag), and writes
`pentest_runs/benchmark-<timestamp>/RESULTS.md`.

```bash
cp bench.example.json bench.json
cp scope-bench.example.json scope-bench.json
make bench-dry                        # check limits only, no spend
make bench                            # run the grid
```

The full end-to-end quickstart (prerequisites, clone, key, target, worker image) is in
[../BENCHMARK.md](../BENCHMARK.md).

What the setup holds constant:

- **Same setup for every cell.** The whole grid shares one scope, so every framework runs
  under the same model, request cap, time limit and mode. Each run records its own mode,
  image and caps into `rows.jsonl`, and `RESULTS.md` shows the mode and image next to each
  cell, so the uniformity is auditable from the results alone.
- **Repeats, not a single run.** Set `repeats` above 1 and `RESULTS.md` averages the repeats
  of each framework×model cell and shows the min-max range, so one lucky or unlucky run is
  not read as a score. The per-run detail stays in `rows.jsonl`.
- **The target is not open to the world.** The benchmark Juice Shop binds to the bridge
  gateway, not `0.0.0.0`, so it is reachable by the host scorer and the fenced attacker but
  not from the VM's public IP, where outside traffic could otherwise solve challenges.
- **The attacker can't read the answer key.** The benchmark scopes exclude `/api/Challenges`,
  so a framework cannot read the app's own list of intended challenges (which the scorer uses
  to count proven flaws); the scorer reads it directly, off the fenced gateway. Proven
  challenges the app marks solved from a plain page visit rather than a crafted exploit are
  also counted separately, so a page visit is not read as an exploit.

What it does not hold constant, so what the table is not:

- **The dspy agent brings its own answers.** With `dspy_catalog` on (the default) it sends a
  hand-written list of Juice Shop attacks known to land before the model is asked anything, so
  its proven count is a fixed floor for this target. `"dspy_catalog": false` scores the model's
  own choices; both settings are recorded against every row.
- **Startup cost and sampling are not equalised.** One wall clock covers agents whose startup
  costs differ by minutes, and only the dspy agent pins its temperature.
- **Strix has no scored run yet.** It has been run behind this fence with cost and coverage
  recorded, but never in a grid that filled the proven column.
- **The hour ledger carries over.** `max_hours_total` is spent across runs and
  `.pentest-state/<engagement>.hours.json` is never reset, so a grid run on a machine that has
  run it before can get shorter cells. `make bench` reports how many cells the remaining hours
  cover and refuses when not even one cell could get its full run.

### Passive discovery

```bash
uv run --no-sync python -m harness discover example.com
```

Run it only for a domain the client owns and has named. It asks certificate logs
(crt.sh), Cloudflare DNS over HTTPS, RDAP and RIPEstat, and nothing else: no packet
goes to the domain's own hosts. It writes `discovery.json`, `evidence.jsonl` and
`signoff.md`, a list of hosts for the client to tick before any of them go into
`scope.json`. Failed lookups are listed, because the asset list is then incomplete.

If a run crashes, `uv run --no-sync python -m harness cleanup` removes what it left
behind. It only touches containers and networks the runner made.

## What enforces what

| Limit | Where |
|---|---|
| Network fence | The sandbox is on an isolated Docker network. Its only neighbour is the gateway container |
| Scope | Checked against `scope.json` before the start, then per request by the gateway |
| Non-invasive | The gateway passes only GET, HEAD and OPTIONS without a body. Strix also checks risky commands, with DeepSeek V4.1 Flash as judge for every run (`HARNESS_JUDGE_MODEL` to change it; the judge must accept reasoning turned off, which GLM-5.3 does not) |
| Rate and request cap | Gateway |
| Window and hour caps | The runner kills the framework and its containers. The gateway also shuts itself at the same time |
| Memory, CPU, processes | Docker limits on the sandbox |
| Capabilities, privilege escalation, root filesystem | `harness/hardening.py`, applied by the Cairn and DSPy adapters to their own containers. Strix's sandbox is created by Strix itself, so it gets the scope's memory, CPU and pid caps but not the capability drop or the read-only root |
| Model budget | Strix's own budget; or the gateway, for frameworks that call the model from inside their container (Cairn, DSPy) |

### Container confinement

`harness/hardening.py` is the one place that decides how an agent container is confined, so a
new adapter inherits it instead of re-deciding it. Every capability is dropped (an adapter that
needs one names it), `no-new-privileges` is set, and resource caps come from the scope. The
DSPy agent additionally runs with a **read-only root filesystem** as a **non-root user**; Cairn
keeps a writable root, because it is an external image running its own server and its writable
paths are not ours to enumerate.

**Strix is the exception.** Its sandbox is created by Strix's own Docker client through
`harness/strix_entry.py`, not by an adapter calling `hardening.sandbox_kwargs`, so it runs with
Docker's default capability set, a writable root and root inside. It still gets the scope's
memory, CPU and pid caps, and the fence still decides what it can reach. Closing that gap means
applying the confinement inside the fenced backend.

Two details matter:

- **Findings live on an anonymous volume, never a tmpfs.** The harness copies findings out
  *after* the agent exits, and a tmpfs is gone by then, so `docker cp` reports the file missing.
- **Scratch mounts are mode 1777.** Docker mounts a tmpfs root-owned `0755`, so a container
  that dropped to a non-root user cannot write its own scratch. That failure is silent: the
  headless browser could not create a profile, died on a SIGTRAP, and the run still reported a
  rendered page with an empty DOM.

What this does **not** do is decide what the container may reach. That is the internal network
and the gateway's allowlist, and nothing in `hardening.py` can widen either.

An entry in `domains` covers its subdomains. `exclude` wins over `domains`. Only the
hosts given with `--target` can be reached during a run. Unknown settings in
`scope.json` are refused, so a typo cannot drop a limit.

`"mode": "active"` lets all HTTP methods through. Use it only with written approval.

## Limits to know about

- Only HTTP and HTTPS to the target pass. Port scans, WebSockets and other protocols do not.
- The gateway ends TLS, so findings about the target's certificate or ciphers are not valid.
- A GET request can still carry an attack string or trigger a change on a badly built
  site. List sensitive paths in `exclude_paths`.
- The agent's own text can be wrong. A person must confirm findings.

## Cairn

[Cairn](https://github.com/oritera/Cairn) is a separate project under AGPL-3.0, and
its author asks for a commercial licence for commercial use. It is not part of this
repository. `bash setup.sh --with-cairn` fetches a fixed commit and its worker image
(7 GB download, about 35 GB of disk while unpacking).

**Status:** the adapter runs against that commit. It has been tested locally against
OWASP Juice Shop; test it on a local app of your own before pointing it at a real target.

Its agents call the model from inside the container, so the gateway offers them one
extra route to OpenRouter chat completions and adds the key there. The agent never
sees the key. Cairn records facts without a severity.

## DSPy agent

The `dspy` framework is a small pentest agent authored on [DSPy](https://github.com/stanfordnlp/dspy)
(MIT), built in to this repo. Unlike Cairn, its code lives here
(`harness/frameworks/dspy_agent.py` and `containers/dspy-agent/`), but like Cairn it runs in
one container on the fence, from a prebuilt image. Build it once:

```bash
make dspy-image            # docker build -t strix-dspy-agent -f containers/dspy-agent.Dockerfile containers/
```

The agent runs in three stages: read-only recon through the gateway (homepage, `robots.txt`,
`/.well-known/security.txt`, `/ftp/acquisitions.md`, `package.json`, a product search); a
curated catalog of exploit requests that actually land, so the target marks its own
challenges solved (the state-changing `POST` attacks run only under an active scope, matching
the gateway's own rule); and a DSPy module that names further weaknesses and proposes extra
requests, which are sanitized and executed. The catalog is deterministic, so even a mock run
(no model call) proves it; the model only adds. Its model calls go through the gateway's LLM
route like Cairn, so the key stays out of the container and spend is capped there; use a
**chat** model, because DSPy forces Chat Completions and a reasoning model that returns an
empty message can't be parsed. On any model or parse failure it keeps the catalog's findings
rather than failing the run. The adapter refuses to start with a clear message if the image
is missing. See [`../DSPY_ATTACKER.md`](../DSPY_ATTACKER.md) for the design and the proven
counts (10 under a non-invasive scope, 17 under an active one).

**Headless browser.** The image carries Chromium driven through Playwright. A single-page app's
real attack surface is the DOM after its scripts run: on this target the rendered home page gave
82 KB of DOM and eight client-side routes (`#/login`, `#/contact`, `./redirect?to=…`) that a
plain `GET /` does not contain. Recon renders one page with it, and in `--reason react` the
agent also gets the browser as two tools of its own, `browse(path)` and
`interact(path, selector, text)`, next to `http_get`/`http_post`, so it can reach client-side
flaws itself. A cross-site scripting payload only proves itself when a script *runs*, and the
signal is a JavaScript dialog: every visit installs a handler, so a reflected payload (a lead)
and an executed one (`alert` fired, which is proof) are different results, and the executed one is
scored as an attack like any other. The driver, `containers/dspy-agent/browse.py`, runs as a
subprocess because Playwright's sync API will not start inside the model's event loop.

The browser inherits the fence rather than being trusted to respect it: the agent's network is
internal and the target's host name resolves to the gateway, so a browser request meets the same
scope rules as any other. Verified: the page's own request to `/api/Challenges/?name=Score Board`
was refused with *path excluded*, and its `cdnjs.cloudflare.com` fetch never reached the gateway
at all, because that host does not resolve inside the fence.

Two costs are worth knowing. A browser call is **8 gateway requests** (42 before images and
fonts were switched off), charged against the agent's own request budget so its arithmetic is
not a fiction, and a call is refused when the budget cannot pay for it. And the image is 1.5 GB
rather than 244 MB. An older image without the browser still runs, and the result says which
of the two produced it.

## Add a framework

A framework is one adapter class plus a declared manifest.

1. Subclass `Framework` (`harness/frameworks/base.py`) with the lifecycle `problems`,
   `start`, `poll` and `collect`, and a `name`. If it calls the model from inside a
   container, set `needs_llm_route = True` so the gateway adds the capped LLM route (as
   Cairn and DSPy do); attach the container to `run.fence.network` and label it the way the
   Cairn adapter does. Its `collect` returns an `Outcome`, including its own `leads` count of
   claimed weaknesses (the benchmark reads that, not per-framework parsing).
2. Give it a `manifest = Manifest(...)` with `name`, `kind` (`peer` / `optimizer` / `provider`),
   `license`, `external` (True when code or an image is installed separately and never
   vendored, like Cairn), `commercial_ok` and `homepage`.
3. Register it: list the class in `_BUILTIN` in `harness/frameworks/__init__.py`, or, from a
   separate package, advertise it through the `strix_harness.frameworks` entry-point group.
   Built-ins win on a name clash, so a packaged adapter can never shadow a built-in (Strix,
   Cairn or DSPy). A `commercial_ok=False` framework stays off unless the operator passes
   `--allow-noncommercial`.

The full design (manifests, the registry, the framework-neutral scoring seam and the
licensing rules) is in [../ARCHITECTURE.md](../ARCHITECTURE.md).

### Optimizer seam

`harness/optimize.py` adds a separate seam for *tuning* a framework rather than running one.
An `Optimizer` proposes the next run configuration and learns from the shared `Score`
(proven flaws, optionally less a cost penalty); `TextualOptimizer` is a minimal
textual-gradient optimizer that walks a base instruction then one refinement per step and
settles on the best. It needs no model or network of its own, so tuning across a benchmark's
`repeats` adds no spend; a refinement source backed by the gateway LLM route can replace the
fixed refinements, and that spend is capped like any other call.

`harness/tune.py` (`make tune`, or `make tune-mock` for a no-spend dry of the loop) drives
this against the DSPy agent: each trial proposes a strategy instruction, runs the agent on a
fresh target, and scores it by the proven-flaws count, so the optimizer tunes toward what the
target actually confirms. A `GEPA`/`MIPROv2` optimizer can replace the hill climb without
touching the scoring or the runner. See [`../DSPY_ATTACKER.md`](../DSPY_ATTACKER.md) §6.

`harness/traces.py` makes the loop data-centric: every run already logs what it attacked and
what the target did with it, so across runs that is a labelled dataset. It mines those logs
into `(method, path)` signatures with a landed rate, groups them into flaw families, and
splits the families into train and held out. The train side becomes the demos the agent is
seeded with (`--demos`), the held-out families are the part of the target it is handed no
answers for (`--holdout ftp-backup`, repeatable). Without that split, demos drawn from a
target's own proven payloads are simply the fastest way to overfit it, so `--demos` refuses to
run without a `--holdout` (`--holdout none` asks for no holdout on purpose). Per-family scores
also feed `pareto_frontier`, so a strategy that uniquely cracks one family is not averaged
away. Runs whose model step failed are marked invalid and kept out of a candidate's mean,
since they measured the fallback catalog rather than the instruction.

**Freeze the dataset for a comparison.** The logs grow with every trial, so mining on demand
gives each arm a different trainset (38 runs at one arm, 41 by the next). `--demos-file PATH`
writes the mined dataset once and reuses it byte for byte afterwards, and the report states
which dataset produced it.

**Wasted requests are scored next to proven.** Each trial reports how many of its requests went
to payloads the frozen dataset records as never having landed. On a target where proven barely
moves (3 against 4), that number moved from 4 of 8 to 0 of 8. It is the more sensitive half of the
measurement, so the report carries it per trial and per variant.

```bash
uv run --no-sync python -m harness.tune --mock --optimizer reflective \
  --credit beyond-catalog --demos --holdout ftp-backup \
  --demos-file demos.json                                 # no spend
```

## Try it on a local app

Point a made-up host at something on your own machine:

```json
"domains": ["shop.test"],
"lab_upstreams": {"shop.test": "host.docker.internal:3001"}
```

Then run with `--target http://shop.test:3001`.
