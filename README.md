# Agentic SOC

A reference implementation of a **multi-agent security operations assistant** with the controls a real SOC would demand:
hub-and-spoke agents, on-demand versioned skills, policy-gated MCP tools, human-in-the-loop SOAR workflows, hard safety
gates, CI-enforced evals, metadata-only tracing and cost attribution.

> **Synthetic data only.** Every host, user, IP address, domain and file hash here is fictional (RFC 5737 documentation
> ranges, `.example` domains, fake hashes). This is a portfolio project. It is not affiliated with any employer and contains
> no real security data.

## What it does

An alert comes in. A **coordinator** routes it to specialist agents. They investigate through a **policy gateway**, a
**deterministic scorer** checks their conclusions, and a **SOAR engine** turns the result into a case with proposed
containment actions that **only humans can approve**.

```
alert ──► Coordinator (hub) ──► threat_intel ─┐
                              ├─► soc_response ─┼─► merged report ─► SOAR engine ─► case + proposals ─► human approval
                              └─► detection_eng ┘                         ▲
              every tool call ► Policy Gateway (token, role, deny, rate, args, egress, redact, cap, audit)
              deterministic score, hard gates, priority floors ─────────────┘
```

| Requirement | Where |
|---|---|
| Hub-and-spoke multi-agent design, specialists, in-process tool orchestration | `coordinator.py`, `agents.py` |
| Context distillation of large SIEM / knowledge payloads | `distill.py` (events grouped and capped, measurable reduction) |
| Versioned skills and runbook SOPs, loaded on demand, shipped via pull request | `skills/*.md`, `skills.py`, `agentic-soc skills lint` |
| MCP tool integrations behind a gateway with allow/deny enforcement | `mcp_server.py`, `gateway.py`, `policy/policy.json` |
| SOAR: deterministic scoring, case state machine, approve/deny gates | `soar.py`, `policy/soar.json` |
| Hard policy gates: no autonomous damaging action | see [SECURITY.md](docs/SECURITY.md) |
| Evals, observability, cost governance | `evals.py`, `telemetry.py`, `policy/pricing.json` |
| Secure development: least privilege, secrets, audit | `audit.py`, `.github/workflows/ci.yml`, tests |

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env            # only needed for live Claude runs

agentic-soc alerts                      # the 12 synthetic alerts
agentic-soc triage A-1003               # offline reference model, no API key needed
agentic-soc cases                       # state and pending proposals
agentic-soc approve A-1003 <proposal-id> --as alice
agentic-soc approve A-1003 <proposal-id> --as carol   # crown-jewel host: needs a SOC lead too
agentic-soc audit-verify                # hash-chain integrity
pytest -q && ruff check .
agentic-soc eval                        # golden set + thresholds (exit code 1 on regression)
```

Live Claude: set `ANTHROPIC_API_KEY` in `.env`, then `agentic-soc triage all --mode claude` and
`agentic-soc eval --mode claude`.

MCP: `agentic-soc mcp` serves the tools over stdio (`MCP_ROLE=threat_intel` to change the role). Point any MCP client at it.

## Safety properties (each has a test)

1. **No agent can execute anything.** There is no execute tool in any role. A tripwire tool named `execute_isolate_host` exists
   only to prove the global deny pattern blocks it.
2. **The model never decides the threat score.** It is computed from data. A model that disagrees with it is escalated; a model
   can raise priority but never lower it.
3. **Prompt injection cannot choose targets.** Action targets must already appear in the case's alert or events. An email that
   says "isolate the domain controller" produces no proposal (see alert `A-1006`).
4. **Crown-jewel hosts and VIP/privileged accounts need two distinct approvers including a SOC lead.** Proposals are hash-bound,
   expire after 60 minutes and cannot be edited after creation.
5. **Protected ranges and corporate domains can never be blocked.** A global containment rate limit applies.
6. **Fail safe.** Model outage, budget overrun, repeated denials or step overrun all end in escalation to a human.
7. **Telemetry carries metadata only.** Spans use an attribute allowlist; alert text never reaches a span or the audit log.

## Evals: what the numbers mean

`agentic-soc eval` runs 12 labelled alerts through the full system. In `reference` mode the "model" is a hand-written
playbook, so a perfect score proves **the machinery works** (gates, routing, SOAR, audit), not that any language model is good.
The `naive` baseline (always escalate) scores far lower, which shows the checks can fail. The meaningful measurement is
`--mode claude`; run it on your own account and keep the thresholds in `evals/thresholds.json` honest.
Cost numbers use placeholder prices in `policy/pricing.json`.

## Limits (honest list)

- Synthetic data and a simulated SOAR connector (`executed_actions.jsonl`). Real EDR/IdP integrations would plug in at one place.
- VPC Service Controls and network-level egress controls are deployment features and cannot be implemented in application code;
  the egress allow-list here is the in-code analogue, and `docs/SECURITY.md` lists what the platform must add.
- The reference model is not intelligent. Real Claude behavior has not been validated by the offline test-suite.
- stdio MCP is single-user; a networked deployment needs an API gateway with per-route authentication in front.

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [SECURITY.md](docs/SECURITY.md).
