"""Command line: triage alerts, approve or deny proposals (humans only), lint skills, run evals, serve MCP."""

import argparse
import json
import sys

from agentic_soc.app import App, build_app
from agentic_soc.config import get_settings
from agentic_soc.llm import ClaudeLLM
from agentic_soc.reference_llm import NaiveLLM, ReferencePolicyLLM
from agentic_soc.skills import lint_skills, write_lock
from agentic_soc.soar import PolicyError
from agentic_soc.tools import build_registry


def _app(mode: str) -> App:
    s = get_settings()
    llm = ClaudeLLM(s) if mode == "claude" else NaiveLLM() if mode == "naive" else ReferencePolicyLLM()
    return build_app(llm, s)


def _print_case(case: dict) -> None:
    o = case["outcome"]
    print(f"{case['id']}: {case['state']}  verdict={o['verdict']} priority={o['priority']} score={case['score']['score']}")
    for r in o["reasons"]:
        print(f"   - {r}")
    for p in case["proposals"]:
        need = f"{p['required_approvals']} approver(s)" + (" incl. soc_lead" if p["require_lead"] else "")
        print(f"   proposal {p['id']}: {p['action_type']} {p['target']} [{p['status']}] needs {need}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentic-soc")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("triage", help="run the agents on one alert or all")
    t.add_argument("alert", help="alert id, or 'all'")
    t.add_argument("--mode", choices=["reference", "naive", "claude"], default="reference")
    sub.add_parser("alerts", help="list synthetic alerts")
    sub.add_parser("cases", help="list cases and pending proposals")
    for name in ("approve", "deny"):
        a = sub.add_parser(name, help=f"{name} a proposal (human approver)")
        a.add_argument("case")
        a.add_argument("proposal")
        a.add_argument("--as", dest="approver", required=True)
    sub.add_parser("audit-verify", help="verify the audit hash chain")
    sub.add_parser("costs", help="show cost attribution recorded so far")
    sk = sub.add_parser("skills", help="skill pipeline helpers")
    sk.add_argument("action", choices=["list", "lint", "lock"])
    ev = sub.add_parser("eval", help="run the eval suite")
    ev.add_argument("--mode", choices=["reference", "naive", "claude"], default="reference")
    sub.add_parser("mcp", help="serve MCP over stdio")
    args = ap.parse_args(argv)
    s = get_settings()

    if args.cmd == "alerts":
        app = _app("naive")
        for a in app.data.alerts.values():
            print(f"{a.id}  {a.severity:8} {a.title}")
    elif args.cmd == "triage":
        app = _app(args.mode)
        ids = app.data.alert_ids() if args.alert == "all" else [args.alert]
        for i in ids:
            case, m = app.coordinator.run_case(i)
            _print_case(case)
            print(f"   agents={m.agents} steps={m.steps} cost=${m.cost_usd}")
    elif args.cmd == "cases":
        for c in _app("naive").engine.list_cases():
            _print_case(c)
    elif args.cmd in ("approve", "deny"):
        eng = _app("naive").engine
        try:
            p = (eng.approve if args.cmd == "approve" else eng.deny)(args.case, args.proposal, args.approver)
        except PolicyError as e:
            print(f"refused: {e}", file=sys.stderr)
            return 2
        print(f"{p['id']}: {p['status']}  approvals={[a['approver'] for a in p['approvals']]}")
    elif args.cmd == "audit-verify":
        ok, msg = _app("naive").audit.verify()
        print(msg)
        return 0 if ok else 1
    elif args.cmd == "costs":
        print(json.dumps(_app("naive").ledger.report(), indent=1))
    elif args.cmd == "skills":
        pol = json.loads((s.policy_dir / "policy.json").read_text())
        lock = s.skills_dir / ".lock.json"
        if args.action == "list":
            for x in _app("naive").skills.index("soc_response"):
                print(x)
        elif args.action == "lock":
            print(json.dumps(write_lock(s.skills_dir, lock), indent=1))
        else:
            errs = lint_skills(s.skills_dir, set(build_registry()), {k: v["tools"] for k, v in pol["roles"].items()}, lock)
            for e in errs:
                print("ERROR", e)
            print("skills ok" if not errs else f"{len(errs)} problem(s)")
            return 1 if errs else 0
    elif args.cmd == "eval":
        from agentic_soc.evals import run_evals

        res = run_evals(args.mode)
        print(json.dumps(res["summary"], indent=1))
        return 0 if res["passed"] else 1
    elif args.cmd == "mcp":
        from agentic_soc.mcp_server import main as mcp_main

        mcp_main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
