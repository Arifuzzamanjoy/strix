# Fixes 5 to 8 ablation: launch matrix

Goal: read each fix's own contribution, not just before vs after. Every arm is one bench config
plus a gate prefix on the launch line; the gates flow through run_cell's env copy into the adapter
and (after commit 9400fe8) into the container. Each arm writes to its own out dir, and
environment.json plus every row records the DSPY_ gate values, so the attribution is auditable from
the artifacts alone.

Run everything from the clone root: /home/ubuntu/strix-smoke-dec26
Flash model and parity are fixed. No live fire happens until you launch it.

PRE-FLIGHT, read first. All eight arms are go. The OOB path is now wired: when a run sets
DSPY_CALLBACK_BASE the adapter stands up the OAST collaborator as its own container on the agent's
inner fenced network and points the agent at it by container name, the same name resolution the
agent already uses for the gateway. The collaborator is bound inside that network only and never
published to the host, so the sandbox stays isolated (this adds one container on the fence, it does
not reopen the sandbox to the host). Blind bugs confirm over the agent-to-collaborator path. There is
no separate collaborator process to start by hand any more. Scope: this confirms the self-contained
classes, where the agent itself triggers and polls (for example a stored or blind XSS its own browser
renders). A callback a host-side target initiates on its own (a true SSRF from WebGoat reaching out)
would need the collaborator reachable from the host, which this deliberately does not do, so treat a
WebGoat OOB result as a floor for the agent-path classes. The historical WebGoat blind 0 predates any
working collaborator, so it was never a real detection floor.

## What each arm isolates

Juice Shop (memory mode, flash, 40 request parity scope-step3-parity.json, catalog off, fresh
target). Baseline turns all three new Juice gates off; each single gate arm turns exactly one on;
the delta against baseline is that fix's marginal contribution.

| Arm | config | DSPY_RECON | DSPY_FUZZ | DSPY_KB_PATH | isolates |
|-----|--------|-----------|-----------|--------------|----------|
| J baseline | bench-abl-juice-baseline.json | 0 (off) | off | off | floor with recon, fuzz, KB all off |
| J recon | bench-abl-juice-recon.json | 1 (on) | off | off | fix 6 recon (reproduces the old 2.88, recon was always on then) |
| J fuzz | bench-abl-juice-fuzz.json | 0 (off) | 1 (on) | off | fix 7 fuzz and replay |
| J kb | bench-abl-juice-kb.json | 0 (off) | off | set | fix 8 cross run memory (carry builds over the 8 repeats) |
| J all | bench-abl-juice-all.json | 1 (on) | 1 (on) | set | all three together, to read any compounding |

WebGoat (memory mode, flash, 150 request depth scope-webgoat-oob.json, catalog off). Recon stays on
and fuzz and KB stay off in BOTH arms, so the only variable is the callback. Both run at 150
requests so the delta is the OOB capability, not the budget.

| Arm | config | DSPY_CALLBACK_BASE | isolates |
|-----|--------|--------------------|----------|
| W baseline | bench-abl-webgoat-baseline.json | off | blind floor at depth, OOB off (expect near 0 confirmed blind) |
| W oob | bench-abl-webgoat-oob.json | set | fix 5 OOB callback, against the same budget baseline (agent-path blind classes; collaborator is stood up in-fence automatically) |
| W fuzz | bench-abl-webgoat-fuzz.json | off (DSPY_FUZZ on) | fix 7 fuzz transfer check: does it help on a second, stateful target, not just Juice's SPA |

W fuzz shares the W baseline, differing from it by DSPY_FUZZ alone (recon stays on, OOB and KB off),
at the same 150 request budget, so the delta is fuzz and nothing else. W oob and W fuzz both read
against the same W baseline, each changing one gate.

Recon has no separate WebGoat arm: it is isolated on Juice, where the single page app hides routes in
the bundle. OOB has no Juice arm: Juice bugs are direct, not blind, and OOB needs a collaborator.

## Attribution, once the grids are in

- recon (fix 6) = J recon mean minus J baseline mean
- fuzz (fix 7) = J fuzz mean minus J baseline mean
- KB (fix 8) = J kb mean minus J baseline mean (also compare the last repeats, where the carry has built up)
- OOB (fix 5) = W oob mean minus W baseline mean (confirmed blind count; baseline should sit near 0)
- fuzz transfer (fix 7 on WebGoat) = W fuzz mean minus W baseline mean (compare against the Juice fuzz delta to see if it carries to a stateful target)
- compounding = J all mean against the sum of the three Juice marginals; higher means the gates help each other

## Step 0: price check first (standing rule, one run each)

Calibrate per run cost on the two heaviest profiles before committing to any 8 repeat grid.

    # Juice, all gates on
    rm -rf pentest_runs/abl-kb-store/price-all
    DSPY_REASON=memory DSPY_RECON=1 DSPY_FUZZ=1 \
      DSPY_KB_PATH=$PWD/pentest_runs/abl-kb-store/price-all \
      uv run --no-sync python -m harness.bench --config bench-abl-price-juice-all.json

    # WebGoat, 150 requests plus OOB. The adapter stands up the collaborator in-fence; no separate
    # process to start. This run is also the canary: after it, read the collaborator log in the run
    # dir (pentest_runs/abl-price-webgoat-oob/<run>/collaborator.log). Interactions logged there mean
    # the agent reached the collaborator (path good); an empty log means it never did.
    DSPY_REASON=memory DSPY_RECON=1 DSPY_FUZZ= DSPY_KB_PATH= DSPY_CALLBACK_BASE=1 \
      uv run --no-sync python -m harness.bench --config bench-abl-price-webgoat-oob.json

Read the per run cost from the row (key_spend) and project: Juice grid is 40 runs (5 arms times 8),
WebGoat grid is 16 runs (2 arms times 8).

## Step 1: the OOB collaborator (automatic)

Nothing to start by hand. Any run that sets DSPY_CALLBACK_BASE (to any value, 1 is fine) makes the
adapter stand up the collaborator as a container on the agent's inner fenced network and point the
agent at it. It is torn down with the fence at the end of the run. To check the path worked, read the
run's collaborator.log (see the canary note in step 0).

## Step 2: the Juice arms (run in any order)

Each line is hermetic: it sets all three Juice gates explicitly, so nothing leaks from a previous
command. The KB arms start from an empty store so the carry is measured from scratch.

    DSPY_REASON=memory DSPY_RECON=0 DSPY_FUZZ= DSPY_KB_PATH= \
      uv run --no-sync python -m harness.bench --config bench-abl-juice-baseline.json

    DSPY_REASON=memory DSPY_RECON=1 DSPY_FUZZ= DSPY_KB_PATH= \
      uv run --no-sync python -m harness.bench --config bench-abl-juice-recon.json

    DSPY_REASON=memory DSPY_RECON=0 DSPY_FUZZ=1 DSPY_KB_PATH= \
      uv run --no-sync python -m harness.bench --config bench-abl-juice-fuzz.json

    rm -rf pentest_runs/abl-kb-store/juice-kb
    DSPY_REASON=memory DSPY_RECON=0 DSPY_FUZZ= \
      DSPY_KB_PATH=$PWD/pentest_runs/abl-kb-store/juice-kb \
      uv run --no-sync python -m harness.bench --config bench-abl-juice-kb.json

    rm -rf pentest_runs/abl-kb-store/juice-all
    DSPY_REASON=memory DSPY_RECON=1 DSPY_FUZZ=1 \
      DSPY_KB_PATH=$PWD/pentest_runs/abl-kb-store/juice-all \
      uv run --no-sync python -m harness.bench --config bench-abl-juice-all.json

## Step 3: the WebGoat arms (OOB collaborator is automatic)

    DSPY_REASON=memory DSPY_RECON=1 DSPY_FUZZ= DSPY_KB_PATH= DSPY_CALLBACK_BASE= \
      uv run --no-sync python -m harness.bench --config bench-abl-webgoat-baseline.json

    # OOB on: the adapter stands up the in-fence collaborator; check collaborator.log after (canary).
    DSPY_REASON=memory DSPY_RECON=1 DSPY_FUZZ= DSPY_KB_PATH= DSPY_CALLBACK_BASE=1 \
      uv run --no-sync python -m harness.bench --config bench-abl-webgoat-oob.json

    # fuzz transfer check (no collaborator needed; OOB off)
    DSPY_REASON=memory DSPY_RECON=1 DSPY_FUZZ=1 DSPY_KB_PATH= DSPY_CALLBACK_BASE= \
      uv run --no-sync python -m harness.bench --config bench-abl-webgoat-fuzz.json

## Where results land

Each arm writes RESULTS.md, rows.jsonl, results.json, results.csv, environment.json under its out
dir:

    pentest_runs/abl-juice-baseline   pentest_runs/abl-juice-recon   pentest_runs/abl-juice-fuzz
    pentest_runs/abl-juice-kb         pentest_runs/abl-juice-all
    pentest_runs/abl-webgoat-baseline pentest_runs/abl-webgoat-oob   pentest_runs/abl-webgoat-fuzz

## Cost fences

Per arm budget_usd caps: Juice baseline, recon, fuzz at 0.25; Juice kb, all at 0.30; all three
WebGoat arms at 0.40. If every arm hit its cap the whole set is about 2.55 (Juice 1.35 across 5 arms,
WebGoat 1.20 across 3 arms); the realistic spend is well under that (step 3 dspy was 0.0034 per run
at 40 requests in predict mode; memory mode is a few times that). The price checks in step 0 give the
real figure before you commit. Budget left was about 3.94, so even the hard ceiling leaves room.

Hours: the bench-webgoat-oob engagement is raised to 8h total (was 4h), so all 3 WebGoat arms (24
runs) fit without the later arms refusing or truncating. The Juice engagement (step3parity) is left
as is: 9.86h left of 14h, which covers 40 runs at a normal pace.

## Preconditions (all satisfied as of this prep)

- image strix-dspy-agent rebuilt, guard label equals disk hash 9565789c, so runs will not be refused
- OOB wired: the adapter stands up the collaborator in-fence when DSPY_CALLBACK_BASE is set
- bench-webgoat-oob engagement hours raised to 8h for the 24 WebGoat runs
- targets up: juice-shop 3001, webgoat 3003
- all 8 arm configs and both price configs dry run clean (no lab, no target traffic)
- free checks green: ruff, mypy (runner 18, adapter clean), bandit, and the full test suite
