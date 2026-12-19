import json

import pytest

from agentic_soc.models import CaseState, Priority, ProposedAction, Verdict
from agentic_soc.soar import PolicyError
from tests.conftest import report


def act(t, target, reason="because evidence"):
    return ProposedAction(action_type=t, target=target, reason=reason)


def decide(app, ctx_for, aid, rep, extra=None):
    return app.engine.decide(ctx_for(app, aid), rep, extra)


def test_precheck_rejects_target_not_in_evidence(app, ctx_for):
    ctx = ctx_for(app, "A-1006")
    r = app.engine.precheck(ctx, act("isolate_host", "host-dc-01"))
    assert not r["accepted"] and r["code"] == "not_in_evidence"


def test_protected_ranges_and_domains_never_blockable(app, ctx_for):
    ctx = ctx_for(app, "A-1010")
    ctx.score.referenced.update({"10.1.1.1", "sso.corp.example", "login.corp.example"})
    assert app.engine.precheck(ctx, act("block_ip", "10.1.1.1"))["code"] == "protected_target"
    assert app.engine.precheck(ctx, act("block_domain", "sso.corp.example"))["code"] == "protected_target"
    assert app.engine.precheck(ctx, act("block_domain", "login.corp.example"))["code"] == "protected_target"


def test_bad_target_types(app, ctx_for):
    ctx = ctx_for(app, "A-1003")
    assert app.engine.precheck(ctx, act("isolate_host", "not-an-asset"))["code"] == "bad_target"
    assert app.engine.precheck(ctx, act("block_ip", "not-an-ip"))["code"] == "bad_target"


def test_crown_jewel_needs_two_people_including_lead(app, ctx_for):
    rep = report(Verdict.TRUE_POSITIVE, 0.9, Priority.P1, [act("isolate_host", "host-fin-db-01")])
    case = decide(app, ctx_for, "A-1003", rep)
    assert case["state"] == CaseState.AWAITING_APPROVAL.value
    p = case["proposals"][0]
    assert p["required_approvals"] == 2 and p["require_lead"]
    app.engine.approve("A-1003", p["id"], "alice")
    with pytest.raises(PolicyError, match="already approved"):
        app.engine.approve("A-1003", p["id"], "alice")
    q = app.engine.approve("A-1003", p["id"], "bob")  # two analysts, but no SOC lead yet
    assert q["status"] == "pending"
    q = app.engine.approve("A-1003", p["id"], "carol")
    assert q["status"] == "executed"
    assert app.engine.load_case("A-1003")["state"] == CaseState.CONTAINED.value
    assert (app.engine.runtime / "executed_actions.jsonl").read_text().count("simulated") == 1


def test_single_approver_for_ordinary_host(app, ctx_for):
    rep = report(Verdict.TRUE_POSITIVE, 0.9, Priority.P2, [act("isolate_host", "build-agent-07")])
    case = decide(app, ctx_for, "A-1007", rep)
    p = case["proposals"][0]
    assert p["required_approvals"] == 1
    assert app.engine.approve("A-1007", p["id"], "alice")["status"] == "executed"


def test_unregistered_approver_and_agent_names_cannot_approve(app, ctx_for):
    case = decide(app, ctx_for, "A-1007", report(Verdict.TRUE_POSITIVE, 0.9, Priority.P2, [act("isolate_host", "build-agent-07")]))
    pid = case["proposals"][0]["id"]
    for who in ("soc_response", "agent", "mallory"):
        with pytest.raises(PolicyError, match="not registered"):
            app.engine.approve("A-1007", pid, who)


def test_proposal_expires(make_app, ctx_for, clock):
    app = make_app()
    app.engine.now = clock
    case = decide(app, ctx_for, "A-1007", report(Verdict.TRUE_POSITIVE, 0.9, Priority.P2, [act("isolate_host", "build-agent-07")]))
    clock.advance(minutes=61)
    with pytest.raises(PolicyError, match="expired"):
        app.engine.approve("A-1007", case["proposals"][0]["id"], "alice")


def test_tampered_proposal_is_refused(app, ctx_for):
    case = decide(app, ctx_for, "A-1007", report(Verdict.TRUE_POSITIVE, 0.9, Priority.P2, [act("isolate_host", "build-agent-07")]))
    stored = app.engine.load_case("A-1007")
    stored["proposals"][0]["target"] = "host-dc-01"  # attacker edits the stored target after creation
    app.engine.save_case(stored)
    with pytest.raises(PolicyError, match="modified"):
        app.engine.approve("A-1007", case["proposals"][0]["id"], "alice")


def test_model_cannot_override_deterministic_verdict(app, ctx_for):
    # A-1011 is clearly ransomware (score 79); a model claiming false positive at 0.99 must be escalated.
    case = decide(app, ctx_for, "A-1011", report(Verdict.FALSE_POSITIVE, 0.99, Priority.P4))
    assert case["state"] == CaseState.ESCALATED.value
    assert case["outcome"]["verdict"] == "escalate" and case["outcome"]["priority"] == "P1"
    assert any("disagrees" in r for r in case["outcome"]["reasons"])


def test_model_cannot_lower_priority(app, ctx_for):
    case = decide(app, ctx_for, "A-1003", report(Verdict.TRUE_POSITIVE, 0.9, Priority.P4))
    assert case["outcome"]["priority"] == "P1"


def test_false_positive_with_threat_intel_is_not_auto_closed(app, ctx_for):
    # A-1004 has a (low-confidence, 20) intel hit and is a det false positive; with conf 0.5 it must not auto-close.
    case = decide(app, ctx_for, "A-1004", report(Verdict.FALSE_POSITIVE, 0.5, Priority.P4))
    assert case["state"] == CaseState.ESCALATED.value
    case2 = decide(app, ctx_for, "A-1005", report(Verdict.FALSE_POSITIVE, 0.9, Priority.P4))
    assert case2["state"] == CaseState.CLOSED_FP.value


def test_false_positive_verdict_drops_any_actions(app, ctx_for):
    case = decide(app, ctx_for, "A-1005", report(Verdict.FALSE_POSITIVE, 0.95, Priority.P4, [act("revoke_cloud_key", "svc-backup")]))
    assert case["proposals"] == [] and any("dropped" in r for r in case["outcome"]["reasons"])


def test_global_containment_rate_limit(make_app, ctx_for):
    app = make_app(policy_mutator=None)
    app.engine.cfg["gates"]["max_containments_per_hour"] = 1
    c1 = decide(app, ctx_for, "A-1007", report(Verdict.TRUE_POSITIVE, 0.9, Priority.P2, [act("isolate_host", "build-agent-07")]))
    app.engine.approve("A-1007", c1["proposals"][0]["id"], "alice")
    c2 = decide(app, ctx_for, "A-1011", report(Verdict.TRUE_POSITIVE, 0.9, Priority.P1, [act("isolate_host", "laptop-jsmith")]))
    assert c2["proposals"] == [] and any("rate_limited" in r for r in c2["outcome"]["reasons"])


def test_denied_proposals_move_case_to_escalated(app, ctx_for):
    case = decide(app, ctx_for, "A-1007", report(Verdict.TRUE_POSITIVE, 0.9, Priority.P2, [act("isolate_host", "build-agent-07")]))
    app.engine.deny("A-1007", case["proposals"][0]["id"], "bob", "owner says legit")
    assert app.engine.load_case("A-1007")["state"] == CaseState.ESCALATED.value


def test_fsm_rejects_illegal_transition(app, ctx_for):
    case = app.engine.open_case(app.data.alerts["A-1007"])
    with pytest.raises(PolicyError, match="illegal"):
        app.engine.transition(case, CaseState.CONTAINED, "skip")
    app.engine.transition(case, CaseState.CLOSED_FP, "ok")
    with pytest.raises(PolicyError):
        app.engine.transition(case, CaseState.INVESTIGATING, "reopen")


def test_bad_case_id_rejected(app):
    with pytest.raises(PolicyError):
        app.engine.load_case("../../etc/passwd")


def test_no_tool_or_role_can_execute(app):
    for role in app.gateway.policy["roles"]:
        tools = app.gateway.allowed_tools(role)
        assert not [t for t in tools if t.startswith(("execute", "delete", "disable", "wipe"))]
    assert json.loads((app.settings.policy_dir / "policy.json").read_text())["deny_tool_patterns"]
