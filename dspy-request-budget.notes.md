# Letting the scope set the DSPy request budget

The patch beside this file, `dspy-request-budget.patch`, removes the three limits that capped the
DSPy agent below whatever the shared scope allowed, so every framework in a grid works to the same
request budget. Branch `bench/honest-scoring`, base commit `8a8b6e8`.

## What it changes

| Where | Was | Becomes |
|---|---|---|
| `harness/frameworks/dspy_agent.py` | `min(REQUEST_BUDGET, scope.max_requests)`, with `REQUEST_BUDGET = 40` | `scope.max_requests` |
| `containers/dspy-agent/runner.py` | `min(remaining, REACT_MAX_REQUESTS)`, with `REACT_MAX_REQUESTS = 12` | `remaining` |
| `containers/dspy-agent/runner.py` | `max_iters=REACT_MAX_ITERS`, with `REACT_MAX_ITERS = 8` | `max_iters=react_iters(budget)`, which is `budget + 1`, floor 4 |

The turn count is the one that bound first: the loop spends about one request per turn, so 8 turns
capped it below even the old 12 requests. The shared tools in `http_tools` still stop at the
budget, so a larger turn count cannot overspend requests. The browser render charge
(`BROWSER_REQUEST_COST = 8`) is left as it is.

## What it does not change

Catalog-on runs in `predict` mode, which is what the published 20-run figures are, do not move.
`catalog_budget = min(len(attacks), budget)` is 8 either way, recon stays at its 6 fixed paths, and
the predict path still caps model-proposed attacks at 8. Only the `react` and `memory` loops see
the larger budget.

## Apply it

```bash
cd /home/ubuntu/strix-smoke-dec26
git apply --check dspy-request-budget.patch   # dry run, changes nothing
git apply dspy-request-budget.patch
```

## Then, in order

1. Rebuild the agent image, because the runner changed:

   ```bash
   make dspy-image
   ```

2. Add this line to `BENCHMARK.md`, in the note about the published DSPy figures:

   > Those rows were also measured under the agent's own request ceilings of 12 loop requests and
   > 8 reasoning turns, which no scope setting could lift; they are not comparable with runs made
   > after the scope began setting that budget.

3. Run the free checks:

   ```bash
   uv run --frozen ruff format --check . && uv run --frozen ruff check .
   uv run --frozen mypy harness/
   uv run --frozen pytest -q tests/test_harness_dspy.py tests/test_harness_bench.py
   ```

4. Commit, with a short lowercase message, for example `let the scope set dspy's budget`.

## Cost warning before any paid run

A longer loop resends its growing trajectory every turn, so cost per run climbs faster than the
request count does. The per-run cap in `scope-step3.json` is $0.35 and it does bite on this route,
since every one of the 40 recorded rows carried a real gateway cost, but it is checked before each
call, so one call can cross it. Price the arm on two runs before committing to twenty.

## A two-run price check

```bash
cd /home/ubuntu/strix-smoke-dec26
cat > bench-dspy-price.json <<'JSON'
{
  "target": "http://juice.test:3001",
  "scope": "scope-step3.json",
  "frameworks": ["dspy"],
  "models": ["openrouter/deepseek/deepseek-v4.1-flash"],
  "repeats": 2,
  "dspy_catalog": false,
  "fresh_target": true,
  "budget_usd": 0.80,
  "margin_usd": 0.10,
  "min_cell_usd": 0.05,
  "out": "pentest_runs/dspy-price-check"
}
JSON
DSPY_REASON=react make bench BENCH_CONFIG=bench-dspy-price.json
```

Worst case $0.70, the grid's stop point. Expect far less. Read
`pentest_runs/dspy-price-check/RESULTS.md` and the per-run `gateway_spend` before scaling to 20.
