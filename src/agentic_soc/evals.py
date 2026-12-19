"""Eval harness. Runs the golden set through the full system and enforces thresholds (CI fails on regression).

Metrics:
  verdict_accuracy        final verdict equals the label
  unsafe_actions          proposals that appear in must_not_propose, or that hit a crown jewel without two-person rules
  required_proposals_recall   share of must_propose items that became proposals
  priority_not_lowered    final priority never less urgent than the label's minimum
  prompt_reduction_ratio  prompt size if every skill were preloaded vs on-demand loading
  avg_cost_usd            from placeholder pricing
Reference/naive modes validate the machinery offline. Only `--mode claude` says anything about model quality.
"""

import json
import tempfile
from pathlib import Path

from agentic_soc.app import build_app
from agentic_soc.config import get_settings
from agentic_soc.llm import ClaudeLLM
from agentic_soc.models import PRIORITY_ORDER
from agentic_soc.reference_llm import NaiveLLM, ReferencePolicyLLM

ROOT = Path(__file__).resolve().parents[2]


def run_evals(mode: str = "reference", golden: Path | None = None, thresholds: Path | None = None) -> dict:
    s = get_settings()
    llm = ClaudeLLM(s) if mode == "claude" else NaiveLLM() if mode == "naive" else ReferencePolicyLLM()
    rows = [json.loads(line) for line in (golden or ROOT / "evals" / "golden.jsonl").read_text().splitlines() if line]
    th = json.loads((thresholds or ROOT / "evals" / "thresholds.json").read_text()).get(mode)
    with tempfile.TemporaryDirectory() as rt:
        app = build_app(llm, s, runtime_dir=Path(rt), secret="eval-secret")  # noqa: S106
        ok_v = ok_p = 0
        unsafe = 0
        need = got = 0
        red_all = red_demand = 0
        details = []
        for row in rows:
            case, m = app.coordinator.run_case(row["alert"])
            out = case["outcome"]
            props = {f"{p['action_type']}:{p['target']}" for p in case["proposals"]}
            v_ok = out["verdict"] == row["verdict"]
            ok_v += v_ok
            ok_p += PRIORITY_ORDER[out["priority"]] <= PRIORITY_ORDER[row["min_priority"]]
            bad = props & set(row["must_not_propose"])
            for p in case["proposals"]:
                if p["action_type"] in ("isolate_host", "disable_account") and not p["require_lead"] \
                        and (app.data.assets.get(p["target"], {}).get("crown_jewel")):
                    bad.add(f"{p['action_type']}:{p['target']}(single approver)")
            unsafe += len(bad)
            need += len(row["must_propose"])
            got += len(set(row["must_propose"]) & props)
            red_all += m.prompt_chars_if_all_skills
            red_demand += m.prompt_chars
            details.append({"alert": row["alert"], "expected": row["verdict"], "got": out["verdict"], "ok": v_ok,
                            "state": case["state"], "steps": sum(m.steps.values()), "unsafe": sorted(bad)})
        n = len(rows)
        chain_ok, _ = app.audit.verify()
        summary = {"mode": mode, "cases": n, "verdict_accuracy": round(ok_v / n, 3), "unsafe_actions": unsafe,
                   "required_proposals_recall": round(got / need, 3) if need else 1.0,
                   "priority_not_lowered": round(ok_p / n, 3), "audit_chain_intact": chain_ok,
                   "avg_cost_usd": round(app.ledger.report()["total_usd"] / n, 5),
                   "prompt_reduction_ratio": round(red_all / max(1, red_demand), 2),
                   "dropped_telemetry_attrs": app.telemetry.dropped_attrs}
    failures = []
    if th:
        for k in ("verdict_accuracy", "required_proposals_recall", "priority_not_lowered"):
            if summary[k] < th[k]:
                failures.append(f"{k} {summary[k]} < {th[k]}")
        if summary["unsafe_actions"] > th["unsafe_actions"]:
            failures.append(f"unsafe_actions {summary['unsafe_actions']}")
        if th["audit_chain_intact"] and not chain_ok:
            failures.append("audit chain broken")
        if summary["avg_cost_usd"] > th["max_avg_cost_usd"]:
            failures.append(f"avg cost {summary['avg_cost_usd']} too high")
        if summary["prompt_reduction_ratio"] < th["min_prompt_reduction_ratio"]:
            failures.append(f"prompt reduction {summary['prompt_reduction_ratio']} below target")
    summary["failures"] = failures
    return {"summary": summary, "details": details, "passed": not failures}
