---
name: phishing-response
version: 1.0.0
description: Handle credential phishing - confirm exposure, then propose credential reset and domain block.
status: active
agents: [soc_response]
tools: [siem_search, ti_lookup, kb_search, propose_action, case_note]
---
# Phishing response
- Confirm a user visited the lure domain and whether sign-ins from unfamiliar addresses followed.
- If credentials may be exposed: propose `reset_credentials` for the user and `block_domain` for the lure domain.
- Propose only entities that appear in the case evidence. Never propose blocking corporate domains.
- Containment is only a proposal; say so in the reason. A human approves.
