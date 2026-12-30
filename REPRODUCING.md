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
git checkout <COMMIT>          # the commit the results you are comparing against name

cp example.env .env            # then set LLM_API_KEY to your own key
make bootstrap                 # pinned deps, images by digest, agent image, pre-flight

cp bench.example.json bench.json
cp scope-bench.example.json scope-bench.json
make bench
```

`make bootstrap` spends nothing and is safe to re-run; `make preflight` re-checks later.
Results land in the config's `out` directory, with one row per run in `rows.jsonl`.

On Docker Desktop (including WSL2), read BENCHMARK.md section 1.1 first: the target must be
published on loopback, not the bridge gateway. Three settings, no code change.

## What the pre-flight checks

Docker; each target image resolving to the **digest** this repo pins, not merely being present;
the agent image built from the agent source in your clone; `uv.lock` and `.python-version`; the
target's host port; your key and its credit; free memory; leftovers; the fence, tested by trying
to break out of it; and a real sandbox created, written to, read back and torn down. It exits
non-zero naming the problem.

## Comparing your numbers with ours

**Compare means and spread over repeats, not single runs.** The agent is an LLM; sampling is
stochastic even with temperature pinned to 0 and DSPy's caches off. What should agree is each
arm's mean and spread, and the direction and rough size of the gap between arms.

Two figures should match closely, not approximately:

- The **confinement string** recorded with every result:
  `caps dropped=ALL added=none no-new-privileges=True read-only-root=True user=agent mem=1536m pids=512`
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

A run that cannot produce a clean result is retried a bounded number of times, then reported
`UNFILLED`. Exit codes: `0` success, `1` error, `2` usage or scope problem.
`uv run --no-sync python -m harness cleanup` clears leftovers.

If something will not reproduce, send `RESULTS.md`, `rows.jsonl`, the confinement string and the
pre-flight output.
