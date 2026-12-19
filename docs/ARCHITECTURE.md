# Architecture

## Flow of one case
1. `Coordinator.run_case` loads the alert, computes the **deterministic score** (`soar.Scorer`) and opens a case (`NEW → INVESTIGATING`).
2. The router model picks specialists. `soc_response` is always included; order is `threat_intel → soc_response → detection_eng`.
3. Each specialist (`SpecialistAgent`) runs a bounded loop. Every turn is a structured `AgentStep`: `load_skill`, `tool` or `finish`.
4. Tool calls go through `Gateway.call`. The agent sees compact, distilled results wrapped as data.
5. The coordinator merges findings. `SoarEngine.decide` reconciles with the score, applies gates, creates proposals and moves the case.
6. Humans approve or deny with `agentic-soc approve|deny`. Only then does the (simulated) connector run.

## Components
| Module | Role |
|---|---|
| `models.py` | Pydantic types; alert `raw` fields are marked untrusted |
| `data.py` | Read access to synthetic data plus behavior signals (beaconing, mass file change, egress, ...) |
| `distill.py` | Deterministic context distillation: group, count, sample ids, indicators, size budget, reduction metrics |
| `tools.py` | Tool registry with strict argument models. Nothing in it changes the outside world |
| `gateway.py` | Token, role, deny patterns, egress, rate limits, validation, redaction, output cap, audit |
| `skills.py` | Frontmatter skills, role scoping, mtime hot reload, lint, version lock |
| `agents.py` | ReAct loop, on-demand skill loading, budgets, circuit breaker |
| `coordinator.py` | Routing, merge rules, fail-safe escalation |
| `soar.py` | Scorer, case state machine, gates, proposals, two-person approval |
| `telemetry.py` | OpenTelemetry spans with attribute allowlist; cost ledger by case, agent and skill |
| `audit.py` | Hash-chained JSONL log, tamper detection |
| `mcp_server.py` | Same tools over MCP, same gateway |
| `evals.py` | Golden set, metrics and thresholds |

## Skill pipeline (no redeploy)
Skills are markdown files with frontmatter (`name`, `version`, `agents`, `tools`, `status`). A change is a pull request:
`agentic-soc skills lint` checks schema, tool names against the registry and role policy, size limit, forbidden phrases and that
a content change bumps the version (`skills/.lock.json`). CI runs lint and evals. After merge the running service re-reads
changed files on the next case. Only the one-line skill index is in the base prompt; a skill's body and tool schemas enter the
context when the agent loads it.

## Context distillation
`siem_search` returns grouped counts, time bounds, sample event ids, tags and external indicators within a size budget
(about 2.5 KB) instead of raw events. `kb_search` returns top excerpts within a budget. Reduction is recorded per call
(`raw_bytes`, `out_bytes`) and aggregated in the eval as the prompt-size ratio against preloading every skill and tool schema.

## Extending
- New tool: add a spec in `tools.py`, list it under roles in `policy/policy.json`, add tests. Names starting with `execute`, `delete`, `disable`, `wipe` are always denied.
- New skill: add `skills/<name>.md`, run `agentic-soc skills lint`, then `skills lock` to update the lock in the same PR.
- New gate: add to `SoarEngine._gate` and a test in `tests/test_soar.py`.
