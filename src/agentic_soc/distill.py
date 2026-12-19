"""Context distillation: shrink large SIEM and knowledge-base payloads before the model sees them.

Deterministic on purpose: the compact form keeps counts, time bounds, sample ids and indicators, so a
reviewer can always trace a claim back to event ids, and the reduction is measurable.
"""

import json
from collections import defaultdict

from agentic_soc.data import is_private


def approx_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def distill_events(events: list[dict], budget_chars: int = 2500) -> tuple[dict, dict]:
    raw = json.dumps(events, separators=(",", ":"))
    groups: dict[tuple, dict] = defaultdict(
        lambda: {"n": 0, "first": None, "last": None, "ids": [], "tags": set(), "bytes_out": 0})
    iocs: set[str] = set()
    for ev in events:
        key = (ev["type"], ev["host"], ev["user"], ev["action"], ev["outcome"], ev["dst_ip"] or ev["domain"] or ev["src_ip"])
        g = groups[key]
        g["n"] += ev["count"]
        g["first"] = min(filter(None, [g["first"], ev["ts"]]))
        g["last"] = max(filter(None, [g["last"], ev["ts"]]))
        if len(g["ids"]) < 3:
            g["ids"].append(ev["id"])
        g["tags"].update(ev["tags"])
        g["bytes_out"] += ev["bytes_out"]
        for x in (ev["src_ip"], ev["dst_ip"], ev["domain"]):
            if x and not is_private(x):
                iocs.add(x)
    rows = []
    for (type_, host, user, action, outcome, peer), g in sorted(groups.items(), key=lambda kv: -kv[1]["n"]):
        rows.append({k: v for k, v in {
            "type": type_, "host": host, "user": user, "action": action, "outcome": outcome or None, "peer": peer,
            "count": g["n"], "first": g["first"], "last": g["last"], "sample_ids": g["ids"],
            "tags": sorted(g["tags"]) or None, "bytes_out": g["bytes_out"] or None}.items() if v is not None})
    summary = {"events_total": sum(e["count"] for e in events), "groups": rows, "external_indicators": sorted(iocs),
               "truncated_groups": 0}
    while len(json.dumps(summary, separators=(",", ":"))) > budget_chars and len(summary["groups"]) > 1:
        summary["groups"].pop()
        summary["truncated_groups"] += 1
    out = json.dumps(summary, separators=(",", ":"))
    return summary, {"raw_bytes": len(raw), "out_bytes": len(out), "ratio": round(len(raw) / max(1, len(out)), 1)}


def distill_kb(docs: list[dict], budget_chars: int = 1200) -> tuple[list[dict], dict]:
    raw = json.dumps(docs, separators=(",", ":"))
    out, used = [], 0
    for d in docs:
        remaining = budget_chars - used
        if remaining <= 80:
            break
        text = d["text"].strip().replace("\n", " ")[:remaining]
        out.append({"doc": d["doc"], "excerpt": text})
        used += len(text) + len(d["doc"])
    out_s = json.dumps(out, separators=(",", ":"))
    return out, {"raw_bytes": len(raw), "out_bytes": len(out_s), "ratio": round(len(raw) / max(1, len(out_s)), 1)}
