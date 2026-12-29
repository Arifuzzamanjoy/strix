# Cross-run technique memory

Fix 8 of the DSPY agent work, and the last of the four. The memory loop (reason=memory) keeps a
structured store of the attack surface, but that store is built fresh every run and thrown away at
the end. A technique that paid off last run is relearned from nothing this run. This fix adds a
small knowledge base that persists between runs and biases the planner toward the vulnerability
classes that have been landing, so experience accumulates instead of resetting.

The line this fix is careful to stay on: it stores generic technique outcomes, never target-specific
answers. That distinction is the whole point of the benchmark (see the note above the technique
library in `runner.py`), so it is worth stating plainly before the design.

## 1. What the research says

Carrying experience between runs is the experiential-agent line of work:

- ExpeL turns an agent's past trials into ranked natural-language insights and reuses them on unseen
  tasks in a single attempt, with no weight update. The insights are distilled and general, not a
  replay of specific answers. That is the model this fix follows.
- Reflexion keeps verbal self-critique in episodic memory and improves across attempts at a task.
- Voyager maintains a skill library of verified, reusable programs and refines them with feedback.
- The formal pentest work frames reusable knowledge as attack templates with parameters: the
  template generalizes, the parameters are filled per target. PentestAgent keeps a RAG knowledge
  base updated as techniques are added; pentestkit keeps its accumulated fixes general, with no
  challenge-specific hardcoding.
- The caution that shapes the design: retrieved memory has to be screened for relevance before it
  enters the prompt, because not every past experience helps the next task. So the store here is
  small, generic, and framed to the planner as leads, not answers.

## 2. The design

The store is a list of insights, one per technique class, each a win/attempt tally:

    {"technique": "sqli", "wins": 3, "attempts": 4}

The class vocabulary is exactly the one the run already uses for its tried list (sqli, xss,
path-traversal, auth, state-change). There is deliberately no target host, no path, no payload and
no challenge id in the store, so it is reusable experience about which classes pay off, not a lookup
table of solutions for one target.

- `distill_insights(sink, claimed)` reduces a finished run to insights: an attempt is a request the
  target acted on (a non-4xx landed request) under an attack class, a win is a class named in a
  reported finding, and each is collapsed to one entry per class per run, so a tally reads "won in N
  of the M runs that tried it" rather than counting raw requests.
- `merge_kb(existing, new)` folds a run's insights into the store, summing wins and attempts per
  class, ranking, and capping the store.
- `render_kb_priors(insights)` renders a compact, win-rate-ranked line for the planner, or nothing
  when the store is empty. It is labelled "techniques that have paid off in past runs (leads, not
  answers)", so the planner treats it as a prior to weigh, not a route to trust.
- `load_kb` / `save_kb` read and write the store as JSON, tolerating a missing or corrupt file as an
  empty store.

In the memory loop, when a store is configured the priors are appended to the attack-state view the
planner reads each round, and the run's wins are folded back into the store at the end. The store is
read and written through `DSPY_KB`, a path; the adapter forwards it from `DSPY_KB_PATH`.

## 3. Budget and the 40-request parity

The knowledge base touches the prompt, not the target. Loading, rendering and saving make no target
requests, so the 40-request budget and its accounting are untouched. The priors ride in the
planning passes, which already spend tokens rather than requests.

The store is off unless the run sets `DSPY_KB`. With it unset, the priors are empty, the attack-state
view and the planner prompt are byte-for-byte what they were without this fix, and nothing is
written. So an ordinary run and the recorded benchmark grids are unchanged; the store only adds a
prior when a run asks for one.

## 4. Validation (free checks)

- `tests/test_harness_dspy.py` covers the store: `distill_insights` maps landed requests and
  findings to the generic classes and drops a 4xx; `merge_kb` sums tallies and caps the store;
  `render_kb_priors` ranks by win rate and is empty for an empty store; `load_kb`/`save_kb`
  round-trip and tolerate a missing, corrupt, or wrong-shaped file; the memory loop threads the
  priors into the planner and persists the run's wins when `DSPY_KB` is set, and leaves the prompt
  unchanged when it is not; and the adapter forwards `DSPY_KB_PATH`.
- ruff and mypy stay green and the full suite passes with no change to any existing test, so the
  capability adds and nothing regresses.

## 5. Running it live

Cross-run memory needs a store that outlives the container. Point the agent at a path on a volume
that persists between runs and set the adapter's `DSPY_KB_PATH` to it:

    # launch the run with DSPY_KB_PATH=/out/kb.json on a volume kept between runs

The first run starts from an empty store and writes its wins; each later run reads the accumulated
priors and adds to them. With `DSPY_KB_PATH` unset, every run resets as before. Live-fire stays a
manual launch.

## 6. Limits

- The store is coarse on purpose. It records which classes pay off, not how to exploit any one
  endpoint, so it steers the planner's priorities rather than handing it a solution. That is the
  design constraint, not a shortcoming: a target-specific store would be the answer catalog the
  benchmark measures around.
- A prior is a bias, not a fact. A class that paid off on past targets may be a dead end on a new
  one; the planner still has to earn every finding against the live target, and a wrong prior costs
  a planning pass, not a target request.
- Wins are read from the agent's own reported findings. The harness still scores proven flaws
  target-side, so an inflated self-report changes only which class the planner tries first, never
  what counts as proven.

## 7. References

- ExpeL: LLM Agents Are Experiential Learners (ranked insights carried to unseen tasks):
  https://arxiv.org/abs/2308.10144
- Reflexion: Language Agents with Verbal Reinforcement Learning:
  https://arxiv.org/abs/2303.11366
- Voyager: An Open-Ended Embodied Agent with a skill library:
  https://arxiv.org/abs/2305.16291
- PentestAgent (a RAG knowledge base updated with new techniques):
  https://arxiv.org/abs/2411.05185
- Automated Penetration Testing: Formalization and Realization (attack templates with parameters):
  https://arxiv.org/abs/2412.12745
