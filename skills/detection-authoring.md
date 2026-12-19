---
name: detection-authoring
version: 1.0.0
description: Turn an investigated alert into a draft detection idea for pull-request review.
status: active
agents: [detection_eng]
tools: [siem_search, kb_search, draft_detection, case_note]
---
# Detection authoring
1. Search the SIEM for the entity to see the pattern behind the alert.
2. Check `kb_search` for expected benign activity the rule must exclude (windows, scheduled jobs, scanners).
3. Save exactly one `draft_detection`: title, logic in plain pseudo-query form, and rationale including exclusions.
4. Drafts are never deployed from here. They go through review in a pull request.
