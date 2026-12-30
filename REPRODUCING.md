# Reproducing the benchmark

## Requirements

- Linux, or Windows with WSL2. **x86-64 only**: both target images are `linux/amd64`. On ARM
  they refuse to start or run emulated, which changes timing and so changes what an agent
  finishes inside a wall-clock cap.
- Docker 28 or newer, running and usable from your shell.
- 8 GB RAM, ~8 GB disk.
- `uv` (https://docs.astral.sh/uv/getting-started/installation/). It installs the pinned Python.
- An OpenRouter key with a few dollars of credit. A full grid costs cents.

## Run it

```bash
git clone https://github.com/Arifuzzamanjoy/strix.git
cd strix
git checkout harden/reproducible-benchmark   # has this guide and the configs below

cp example.env .env            # then set LLM_API_KEY to your own key
make bootstrap BENCH_CONFIG=bench-val-memory.json   # pinned deps, images by digest, agent image, pre-flight

# design arm: plan-act-verify, no cross-run memory   (20 runs, about $0.12)
DSPY_REASON=memory \
  uv run --no-sync python -m harness.bench --config bench-val-memory.json

# plain arm: flat ReAct, active recon off            (20 runs, about $0.07)
DSPY_REASON=react DSPY_RECON=0 \
  uv run --no-sync python -m harness.bench --config bench-val-plain.json
```

Those two are the comparison below, and everything they need is in this clone. Add `--dry-run`
to either to check the setup without spending anything. `make bootstrap` spends nothing and is
safe to re-run; `make preflight` re-checks later. Results land in the config's `out` directory,
one row per run in `rows.jsonl`.

The two configs are set up for Docker Desktop and WSL2. **On a plain Linux Docker daemon, delete
`juice_bind` and `juice_host` from both files before `make bootstrap`.** The comparison section
below says why.

`make bench` is a different, optional benchmark: it runs `bench.example.json`, which compares
Cairn and Strix on port 3001. Nothing above fetches Cairn, so build its image first by the
recipe in BENCHMARK.md section 4, and apply the Docker Desktop settings to `scope-bench.json`
and `bench.json` too.

## What the pre-flight checks

Docker; each target image resolving to the **digest** this repo pins, not merely being present;
the agent image built from the agent source in your clone; `uv.lock` and `.python-version`; the
target's host port; your key and its credit; free memory; leftovers; the fence, tested by trying
to break out of it; and a real sandbox created, written to, read back and torn down. It exits
non-zero naming the problem.

## Reproducing the design-vs-plain comparison

The two commands under "Run it" are the two arms behind the crafted-exploit figures
(2.90 vs 1.20). The arm is chosen by the environment variables, not by the config.

Both configs pin the same model, `max_requests` 40, catalog off, a fresh target per run, and
`scope-val-juice.json` (40 requests, `mode` non-invasive, `memory` 1536m, port 3011). Do not
substitute `scope-step3-parity.json`: it publishes on port 3001 and asks for 2g, so its runs
carry a different confinement string and are not comparable.

The two configs carry the Docker Desktop and WSL2 settings, which is where the recorded runs
were made. **On a plain Linux daemon, delete `juice_bind` and `juice_host` from both.** The
defaults are the bridge gateway `172.17.0.1`, which is where that daemon publishes and reads
the target; loopback is unreachable from containers there. Leave `juice_port` at 3011, and
leave `scope-val-juice.json` alone either way: the fence maps `host.docker.internal` to the
host gateway on both, so its upstream resolves on both.

`DSPY_KB_PATH` must stay unset for both. Setting it adds a cross-run store, which is a third
arm, not this comparison.

### Expected result

The recorded results come from commit `e050c6b` on this branch, 20 runs per arm, DeepSeek
flash, catalog off, Juice Shop v17.1.0. The branch has moved on since: later commits change
documentation and config, and one changes `harness/` to fix four reporting and accounting bugs
(the side-by-side comparison dropped findings that carried no severity; `--dry-run` cleared an
earlier grid's `rows.jsonl`; a cell that never ran was scored as 0 proven; and the report now
carries each finding's evidence). The **agent** source and its image are untouched, and none of
those four changes can move these numbers: every recorded run exited `rc=0` and `finished`, so
none was a cell that never ran, and the rest alter only what the report shows. Re-running the
two arms at the branch tip should reproduce the table below.

| arm | proven mean | SD | range | crafted exploits | SD | range | $/run | $ total |
|---|---|---|---|---|---|---|---|---|
| design (memory) | 4.90 | 1.59 | 3-7 | 2.90 | 1.59 | 1-5 | 0.0061 | 0.1214 |
| plain (react) | 3.30 | 0.87 | 2-5 | 1.20 | 0.83 | 0-3 | 0.0037 | 0.0742 |

On crafted exploits: Mann-Whitney p=0.00099 (rank-biserial +0.59), Welch t p=0.00021
(Cohen's d +1.34). Four of the 20 plain runs proved no exploit at all; none of the design runs
did. Both arms sit on the same page-visit floor of about 2, so compare crafted exploits, not
the proven total.

The two arms differ in two settings at once: the reasoning mode, and active recon, which is on
in the design arm and off in the plain one. The gap measures the design package as a whole, not
the reasoning mode by itself.

## Comparing your numbers with ours

**Compare means and spread over repeats, not single runs.** The agent is an LLM; sampling is
stochastic even with temperature pinned to 0 and DSPy's caches off. What should agree is each
arm's mean and spread, and the direction and rough size of the gap between arms.

Two figures should match closely, not approximately:

- The **confinement string** recorded with every result. For the two arms above, which use
  `scope-val-juice.json`:
  `caps dropped=ALL added=none no-new-privileges=True read-only-root=True user=agent mem=1536m pids=512`
  The `mem=` figure is the scope's, so `make bench` prints `mem=2g` from
  `scope-bench.example.json`. Compare each grid against its own scope.
- The **solvable ceiling** the reset prints: `91 of 107 challenges solvable here`. Juice Shop
  ships 107 and disables 16 in a container.

A difference in either means your setup is not the one we measured, so the numbers are not
comparable. A cell reporting `$0.0000` is not a bug: see the cost note in BENCHMARK.md and read
the grid total.

What is pinned: target image digests (`harness/lab.py`), the agent image by source hash, the
agent's own Python (`python:3.12-slim`, by digest), the dependency tree (`uv.lock`), the host
Python (`.python-version`), temperature 0 for non-reasoning models, DSPy's disk and memory
caches off, and the per-run request budget.

## When it fails

A cell that fails is **not** retried. Its row is written with the non-zero `rc` it exited with
and whatever the run directory yielded, and the grid moves on to the next cell, so a failed
cell costs you a row rather than the grid. Check `rc` in `rows.jsonl` before reading a mean.

Exit codes: `0` the grid ran; `1` a `--dry-run` in which at least one cell failed its checks;
`2` the scope's hour cap cannot fit the grid. `uv run --no-sync python -m harness cleanup`
clears leftovers.

If something will not reproduce, send `RESULTS.md`, `rows.jsonl`, the confinement string and the
pre-flight output.
