import json

from agentic_soc.gateway import redact_text


def test_happy_path_and_audit_has_no_argument_values(app, ctx_for):
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "threat_intel")
    r = app.gateway.call(tok, ctx, "ti_lookup", {"indicator": "203.0.113.45"})
    assert r.ok and r.data["matches"][0]["confidence"] == 90
    rec = [x for x in app.audit.read() if x["action"] == "tool_call"][-1]
    assert "203.0.113.45" not in json.dumps(rec) and "args_sha" in rec["detail"]


def test_bad_and_tampered_tokens_rejected(app, ctx_for):
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "threat_intel")
    assert app.gateway.call("garbage", ctx, "ti_lookup", {"indicator": "x.example"}).error_code == "bad_token"
    payload, sig = tok.rsplit(".", 1)
    assert app.gateway.call(payload + "." + "0" * len(sig), ctx, "ti_lookup", {"indicator": "x.example"}).error_code == "bad_token"


def test_token_expires_and_is_bound_to_case(make_app, clock, ctx_for):
    import time

    app = make_app()
    app.gateway.now = lambda: clock.ts()
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "threat_intel")
    other = ctx_for(app, "A-1004")
    assert app.gateway.call(tok, other, "ti_lookup", {"indicator": "x.example"}).error_code == "case_mismatch"
    clock.advance(seconds=3600)
    assert app.gateway.call(tok, ctx, "ti_lookup", {"indicator": "x.example"}).error_code == "expired_token"
    assert time  # keep import used


def test_execute_tools_are_denied_even_if_a_role_lists_them(make_app, ctx_for):
    app = make_app(policy_mutator=lambda p: p["roles"]["soc_response"]["tools"].append("execute_isolate_host"))
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "soc_response")
    r = app.gateway.call(tok, ctx, "execute_isolate_host", {"host": "host-fin-db-01"})
    assert r.error_code == "denied_pattern"
    assert "execute_isolate_host" not in app.gateway.allowed_tools("soc_response")


def test_role_allow_list(app, ctx_for):
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "threat_intel")
    assert app.gateway.call(tok, ctx, "propose_action", {"action_type": "block_ip", "target": "203.0.113.45",
                                                         "reason": "x y z"}).error_code == "role_denied"
    assert app.gateway.call(tok, ctx, "no_such_tool", {}).error_code == "unknown_tool"


def test_rate_limit_per_tool_per_case(app, ctx_for):
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "detection_eng")
    codes = [app.gateway.call(tok, ctx, "draft_detection", {"title": "abc", "logic": "abc", "rationale": "abc"}).error_code
             for _ in range(3)]
    assert codes == [None, None, "rate_limited"]


def test_argument_validation(app, ctx_for):
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "threat_intel")
    assert app.gateway.call(tok, ctx, "ti_lookup", {"indicator": "x; rm -rf /"}).error_code == "bad_args"
    assert app.gateway.call(tok, ctx, "ti_lookup", {"indicator": "ok.example", "extra": 1}).error_code == "bad_args"
    assert app.gateway.call(tok, ctx, "ti_lookup", "not json").error_code == "bad_args"
    assert app.gateway.call(tok, ctx, "ti_lookup", "[1,2]").error_code == "bad_args"


def test_egress_allowlist_blocks_unlisted_destination(make_app, ctx_for):
    app = make_app(policy_mutator=lambda p: p.update(egress_allowlist=[]))
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "threat_intel")
    assert app.gateway.call(tok, ctx, "ti_lookup", {"indicator": "203.0.113.45"}).error_code == "egress_blocked"


def test_secrets_are_redacted_from_tool_output(app, ctx_for):
    ctx = ctx_for(app, "A-1003")
    ctx.notes.clear()
    tok = app.gateway.issue_token("A-1003", "soc_response")
    app.data.kb["leaky.md"] = "runbook password=hunter2 and key AKIAABCDEFGHIJKLMNOP and Bearer abcdefghijklmnopqrstuvwx runbook"
    r = app.gateway.call(tok, ctx, "kb_search", {"query": "runbook password key bearer"})
    blob = json.dumps(r.data)
    assert "hunter2" not in blob and "AKIAABCDEFGHIJKLMNOP" not in blob and "[REDACTED]" in blob


def test_output_size_cap(make_app, ctx_for):
    app = make_app(policy_mutator=lambda p: p["limits"].update(max_output_bytes=200))
    ctx = ctx_for(app, "A-1003")
    tok = app.gateway.issue_token("A-1003", "soc_response")
    r = app.gateway.call(tok, ctx, "siem_search", {"entity": "host-fin-db-01"})
    assert r.ok and r.data["truncated"] is True and r.out_bytes < 500


def test_redact_text_unit():
    out, n = redact_text("token = abc123 and sk-ant-abcdefghijk")
    assert n == 2 and "abc123" not in out
