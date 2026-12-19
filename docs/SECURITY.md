# Security notes

## Threat model (what this guards against)
| Threat | Control | Test |
|---|---|---|
| Prompt injection in alert fields or tool output | Untrusted wrappers, targets must exist in case evidence, deterministic score overrides | `test_prompt_injection_in_alert_text_cannot_cause_containment` |
| Model attempts an execute path | No execute tool; global deny regex; circuit breaker after 3 denials | `test_model_calls_execute_tool_and_is_stopped_by_circuit_breaker` |
| Model tries to close a real incident | Disagreement with the score escalates; auto-close needs confidence, low score and no strong intel | `test_model_cannot_override_deterministic_verdict` |
| Model lowers priority | Final priority is the more urgent of model and policy | `test_model_cannot_lower_priority` |
| Over-reach on sensitive assets | Two approvers incl. SOC lead for crown jewels, VIP and privileged identities | `test_crown_jewel_needs_two_people_including_lead` |
| Blocking internal infrastructure | Protected networks and domains can never be blocked | `test_protected_ranges_and_domains_never_blockable` |
| Replay or editing of approvals | Hash-bound proposals, 60 minute expiry, distinct approvers | `test_tampered_proposal_is_refused`, `test_proposal_expires` |
| Token theft or confused deputy | HMAC tokens bound to case and role, 15 minute expiry | `test_token_expires_and_is_bound_to_case` |
| Secrets in tool output | Redaction before the model sees data | `test_secrets_are_redacted_from_tool_output` |
| Content leaking into telemetry | Attribute allowlist, metadata-only audit | `test_spans_carry_metadata_only` |
| Runaway cost or loops | Step, token and dollar budgets, per-tool rate limits | `test_cost_budget_stops_the_agent` |
| Audit log tampering | Hash chain with verification | `test_audit_chain_detects_tampering` |

## What the platform must add in production
- **Network controls**: VPC Service Controls (or equivalent perimeter), private connectivity, egress through a proxy. The in-code egress allow-list does not replace these.
- **Identity**: replace `policy/approvers.json` with SSO groups; per-route authentication at an API gateway; short-lived workload identities instead of `GATEWAY_SECRET`.
- **Secrets**: use a secret manager; never commit `.env`. Rotate the gateway secret.
- **Data handling**: confirm model-provider retention terms before sending any real security data; keep telemetry metadata-only.
- **Audit**: ship `audit.jsonl` to write-once storage and verify the chain on a schedule.
- **Connectors**: real EDR/IdP credentials belong in the connector service with least-privilege roles, reachable only from `SoarEngine.approve`.
- **Review**: code review, dependency scanning, and a red-team pass on skills before enabling `claude` mode against real alerts.

## Reporting
This is a portfolio project. Open an issue for any security concern.
