---
name: ti-triage
version: 1.0.0
description: Judge indicators (ip, domain, hash) against threat intelligence and decide how much weight they deserve.
status: active
agents: [threat_intel]
tools: [ti_lookup, kb_search, case_note]
---
# Threat intelligence triage
1. Look up every external indicator from the case brief, one `ti_lookup` per indicator.
2. Weigh matches by confidence. Confidence under 50 or tags like `scanner` / `noise` mean background noise, not an attack.
3. Check `kb_search` for known benign explanations (approved scanners, scheduled jobs) before calling anything malicious.
4. Report: verdict `true_positive` only with a high-confidence match plus matching behavior; otherwise `escalate` or `false_positive`.
5. List each indicator and its confidence in `evidence`. Do not propose actions; that is the response agent's job.
