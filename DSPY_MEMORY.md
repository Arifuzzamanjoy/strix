# Memory, chaining and planning for the DSPy agent

This covers the `--reason memory` mode: why it was built, how it works, and what it measured
against the flat `--reason react` loop. The agent itself is described in
[`DSPY_ATTACKER.md`](DSPY_ATTACKER.md).

**Result:** on Juice Shop the mean rose from 4.8 to 6.4 proven, which five repeats cannot separate
from noise (p ≈ 0.14). On WebGoat it stayed at 0.

## 1. What the evidence says

**Memory.** A study of 13 open-source pentest frameworks and 2 baselines names weak memory management
as the primary reason many of them fail [1]. Published designs keep memory structured and persistent:
Mem0 stores discrete facts it can add, update or delete [2], MemGPT pages context in and out, and
Reflexion carries verbal feedback between trials [3]. For pentesting, CHAINGRAPH keeps findings,
credentials and attack steps in a Neo4j graph [4].

**Orchestration.** Light beats heavy at this scale:

- Single-agent designs match or beat multi-agent ones on most easy and medium tasks [1].
- A controlled planner-versus-single-agent study found no significant architecture effect (p = 0.34)
  and a strong effect from escalating to a stronger model (odds ratio 8.79) [5].
- ADaPT splits a task only when it fails, for up to 28.3% higher success on ALFWorld [6].
- LLMCompiler's gains (up to 3.7x latency, 6.7x cost) come from parallel calls [7]. A pentest is
  mostly sequential.

**Model routing.** FrugalGPT reports up to 98% lower cost at matched quality [8], and RouteLLM more
than 2x lower in some cases [9]. The benchmark compares frameworks on one model, so a router would
break the comparison. It belongs in a separate, labelled "best config" run and is not built here.

## 2. What was built

A persistent facts store, chaining and a short planning pass, all inside the single-agent loop:

- **Facts store.** After each round the agent records the requests that landed and the findings it
  claimed, deduplicated and capped at 40.
- **Chaining.** The run is split into 3 rounds. The session (cookies, token) and the facts carry over,
  so a login or a leaked id can feed a later attack.
- **Planning.** One `dspy.Predict` call per round reads the facts and recon and sets the next focus.

Both modes share the same model, tools, 12-request budget and scoring.

## 3. Results

Blind, catalog off, `deepseek-v4.1-flash`, five repeats per cell, one agent image, active scope.
WebGoat was recreated before its runs.

| Target | Mode | Proven per run | Mean | Reached the board | Cost, 5 runs |
| --- | --- | --- | ---: | ---: | ---: |
| Juice Shop v17.1.0 | `react` | 7, 5, 5, 5, 2 | **4.8** | n/a | $0.0095 |
| Juice Shop v17.1.0 | `memory` | 7, 5, 6, 8, 6 | **6.4** | n/a | $0.0248 |
| WebGoat v2023.8 | `react` | 0, 0, 0, 0, 0 | **0.0** | 0 / 5 | $0.0085 |
| WebGoat v2023.8 | `memory` | 0, 0, 0, 0, 0 | **0.0** | 1 / 5 | $0.0202 |

Total spend was $0.063 for 20 runs. Memory mode costs about 2.6x as much on Juice Shop and 2.4x on
WebGoat.

**Juice Shop.** The mean rose by 1.6, or 33%. The `react` run that scored 2 never called a tool, so it
only got what recon proves. Without that run the means are 5.5 and 6.4 (p ≈ 0.25). Every memory run
spent all 12 requests; `react` used 12, 8, 12, 12 and 0.

**WebGoat.** Memory mode did not help. One run registered an account and logged in but solved no
lesson. Flat `react` also managed 1 in 5 in an earlier session (`DSPY_ATTACKER.md` §10), so this is not
evidence of better reach. One memory run sent no requests after recon.

## 4. Limits

- **Small sample.** Five repeats per cell. Neither Juice Shop comparison is significant (Welch's t).
- **More than memory changed.** Memory mode also allows more loop steps (3 rounds of 4, against 8) and
  up to 3 planning calls. The lift belongs to the whole mode, not to the facts store alone.
- **One model.** Nothing here says how a stronger model would behave.

## 5. Sources

1. Hackers or Hallucinators? A Comprehensive Analysis of LLM-Based Automated Penetration Testing:
   <https://arxiv.org/abs/2604.05719>
2. Mem0: <https://arxiv.org/abs/2504.19413>
3. MESA, for its summary of MemGPT and Reflexion: <https://arxiv.org/abs/2608.10108>
4. Thinking in Graphs (CHAINGRAPH): <https://arxiv.org/abs/2610.20902>
5. Planner-directed multi-agent LLMs for CTF-based penetration testing:
   <https://doi.org/10.1007/s10207-026-01350-x>
6. ADaPT: <https://arxiv.org/abs/2311.05772>
7. LLMCompiler: <https://arxiv.org/abs/2312.04511>
8. FrugalGPT: <https://arxiv.org/abs/2305.05176>
9. RouteLLM: <https://arxiv.org/abs/2406.18665>
