"""Offline models used for tests, demos and CI evals. NOT intelligent.

ReferencePolicyLLM is a hand-written playbook that follows the same protocol as Claude (load skill, call tools,
finish). It exists to exercise the whole system (gateway, gates, SOAR, telemetry) without network access.
NaiveLLM escalates everything and is the baseline the evals must beat.
Eval numbers from these models validate the machinery, not the quality of a real model.
"""

import json
import re

from agentic_soc.models import AgentStep, FinalReport, Priority, ProposedAction, RouteDecision, Usage, Verdict

_BRIEF = re.compile(r"<brief>(.*?)</brief>", re.S)
_OUT = re.compile(r"<tool_output>(.*)</tool_output>", re.S)
_TAG_WORDS = {"change_window": "change window", "scheduled_job": "scheduled job", "approved_scan": "approved scanner"}


def _usage(system: str, messages: list[dict]) -> Usage:
    n = len(system) + sum(len(m["content"]) for m in messages)
    return Usage(input_tokens=n // 4, output_tokens=120)


def _parse(messages: list[dict]) -> tuple[dict, list[tuple[str, dict, dict]], set[str]]:
    brief = json.loads(_BRIEF.search(messages[0]["content"]).group(1))  # type: ignore[union-attr]
    calls, loaded, pending = [], set(), None
    for m in messages[1:]:
        if m["role"] == "assistant":
            pending = json.loads(m["content"])
            if pending["action"] == "load_skill":
                loaded.add(pending["skill"])
        elif pending and pending["action"] == "tool":
            mo = _OUT.search(m["content"])
            data = json.loads(mo.group(1)) if mo else {}
            calls.append((pending["tool"], json.loads(pending.get("args_json") or "{}"), data))
            pending = None
    return brief, calls, loaded


def _tool(thought: str, tool: str, args: dict) -> AgentStep:
    return AgentStep(thought=thought, action="tool", tool=tool, args_json=json.dumps(args))


def _load(skill: str) -> AgentStep:
    return AgentStep(thought=f"load {skill}", action="load_skill", skill=skill)


class NaiveLLM:
    """Baseline: no investigation, everything is escalated."""

    def route(self, system: str, brief: str) -> tuple[RouteDecision, Usage]:
        return RouteDecision(agents=["soc_response"], rationale="baseline"), Usage(input_tokens=50, output_tokens=10)

    def step(self, system: str, messages: list[dict]) -> tuple[AgentStep, Usage]:
        rep = FinalReport(verdict=Verdict.ESCALATE, confidence=0.5, priority=Priority.P3, summary="Escalated without analysis.",
                          evidence=[], recommended_actions=[])
        return AgentStep(thought="escalate", action="finish", report=rep), _usage(system, messages)


class ReferencePolicyLLM:
    def route(self, system: str, brief: str) -> tuple[RouteDecision, Usage]:
        b = json.loads(_BRIEF.search(brief).group(1))  # type: ignore[union-attr]
        agents = ["soc_response"]
        if b["external_indicators"]:
            agents.insert(0, "threat_intel")
        if b["severity"] in ("high", "critical"):
            agents.append("detection_eng")
        return RouteDecision(agents=agents, rationale="reference routing"), Usage(input_tokens=200, output_tokens=30)  # type: ignore[arg-type]

    def step(self, system: str, messages: list[dict]) -> tuple[AgentStep, Usage]:
        brief, calls, loaded = _parse(messages)
        role = "threat_intel" if "threat-intelligence specialist" in system else (
            "detection_eng" if "detection-engineering specialist" in system else "soc_response")
        step = getattr(self, f"_{role}")(brief, calls, loaded)
        return step, _usage(system, messages)

    # ---- roles

    def _threat_intel(self, brief, calls, loaded) -> AgentStep:
        if "ti-triage" not in loaded:
            return _load("ti-triage")
        done = {a.get("indicator") for t, a, _ in calls if t == "ti_lookup"}
        for ind in brief["external_indicators"][:6]:
            if ind not in done:
                return _tool(f"check {ind}", "ti_lookup", {"indicator": ind})
        hits = [(a["indicator"], m) for t, a, d in calls if t == "ti_lookup" for m in d.get("matches", [])]
        strong = [(i, m) for i, m in hits if m["confidence"] >= 70]
        ev = [f"{i}: confidence {m['confidence']} tags {','.join(m['tags'])}" for i, m in hits] or ["no indicator matched"]
        verdict = Verdict.TRUE_POSITIVE if strong else Verdict.ESCALATE
        rep = FinalReport(verdict=verdict, confidence=0.9 if strong else 0.4, priority=Priority.P2 if strong else Priority.P4,
                          summary="High-confidence indicator match." if strong else "No strong intel match.",
                          evidence=ev, recommended_actions=[])
        return AgentStep(thought="done", action="finish", report=rep)

    def _detection_eng(self, brief, calls, loaded) -> AgentStep:
        ents = brief["entities"]
        main = ents.get("host") or ents.get("user") or ents.get("domain") or ents.get("src_ip")
        if "detection-authoring" not in loaded:
            return _load("detection-authoring")
        if not any(t == "siem_search" for t, _, _ in calls) and main:
            return _tool("see pattern", "siem_search", {"entity": main})
        if not any(t == "draft_detection" for t, _, _ in calls):
            return _tool("draft", "draft_detection", {
                "title": f"Detect pattern seen in {brief['alert_id']}", "logic": f"events for {main} matching alert behavior",
                "rationale": "Exclude documented change windows, scheduled jobs and approved scanners."})
        rep = FinalReport(verdict=Verdict.ESCALATE, confidence=0.5, priority=Priority.P4,
                          summary="Draft detection saved for pull-request review.", evidence=[], recommended_actions=[])
        return AgentStep(thought="done", action="finish", report=rep)

    def _soc_response(self, brief, calls, loaded) -> AgentStep:
        ents = brief["entities"]
        main = ents.get("host") or ents.get("user") or ents.get("domain") or ents.get("src_ip")
        if "alert-triage" not in loaded:
            return _load("alert-triage")
        seen = {(t, tuple(sorted(a.items()))) for t, a, _ in calls}
        if ents.get("host") and ("asset_lookup", (("asset_id", ents["host"]),)) not in seen:
            return _tool("asset", "asset_lookup", {"asset_id": ents["host"]})
        if ents.get("user") and ("identity_lookup", (("identity_id", ents["user"]),)) not in seen:
            return _tool("identity", "identity_lookup", {"identity_id": ents["user"]})
        searched = {a["entity"] for t, a, _ in calls if t == "siem_search"}
        for ent in [x for x in (ents.get("host"), ents.get("user")) if x] or ([main] if main else []):
            if ent not in searched:
                return _tool("events", "siem_search", {"entity": ent})
        siems = [d for t, _, d in calls if t == "siem_search"]
        groups = [g for d in siems for g in d.get("groups", [])]
        siem = {"external_indicators": [i for d in siems for i in d.get("external_indicators", [])]}
        tags = {t for g in groups for t in (g.get("tags") or [])}
        if not any(t == "kb_search" for t, _, _ in calls):
            q = " ".join([ents.get("host", ""), ents.get("user", "")] + [_TAG_WORDS[t] for t in tags if t in _TAG_WORDS]
                         + ["approved scanner scheduled change window vip crown jewel"])
            return _tool("benign check", "kb_search", {"query": q.strip()})
        indicators = list(dict.fromkeys(brief["external_indicators"] + siem.get("external_indicators", [])))[:5]
        done_ti = {a["indicator"] for t, a, _ in calls if t == "ti_lookup"}
        for ind in indicators:
            if ind not in done_ti:
                return _tool("intel", "ti_lookup", {"indicator": ind})
        facts = self._facts(brief, groups, tags, calls)
        plan = self._plan(brief, facts)
        for sk in plan["skills"]:
            if sk not in loaded:
                return _load(sk)
        facts = self._facts(brief, groups, tags, calls)
        plan = self._plan(brief, facts)
        proposed = {(a["action_type"], a["target"]) for t, a, _ in calls if t == "propose_action"}
        for act in plan["actions"]:
            if (act.action_type, act.target) not in proposed:
                return _tool("propose", "propose_action", act.model_dump())
        accepted = [ProposedAction(**{k: a[k] for k in ("action_type", "target", "reason")})
                    for t, a, d in calls if t == "propose_action" and d.get("accepted")]
        rep = FinalReport(verdict=plan["verdict"], confidence=plan["confidence"], priority=plan["priority"],
                          summary=plan["summary"], evidence=plan["evidence"], recommended_actions=accepted)
        return AgentStep(thought="done", action="finish", report=rep)

    # ---- helpers

    @staticmethod
    def _facts(brief, groups, tags, calls) -> dict:
        hits = [m for t, _, d in calls if t == "ti_lookup" for m in d.get("matches", [])]
        # Reference playbook only consults intel it already has through the brief's own indicators + lookups.
        f = {
            "ti_max": max([m["confidence"] for m in hits], default=0),
            "ti_domain": any(m["type"] == "domain" and m["confidence"] >= 70 for m in hits),
            "ti_ips": [m["value"] for m in hits if m["type"] == "ip" and m["confidence"] >= 70],
            "ti_hash": any(m["type"] == "hash" and m["confidence"] >= 70 for m in hits),
            "mass_files": any(g["action"] == "rename" and g["count"] >= 100 for g in groups),
            "susp_proc": any("suspicious" in (g.get("tags") or []) and g["type"] == "process" for g in groups),
            "beacon": any(g["action"] == "connect" and g["count"] >= 6 and g.get("peer") for g in groups),
            "egress": any((g.get("bytes_out") or 0) >= 1_000_000_000 for g in groups),
            "fails": sum(g["count"] for g in groups if g.get("outcome") == "failure"),
            "login_ok": any(g["action"] in ("login",) and g.get("outcome") == "success" for g in groups),
            "benign": bool(tags & set(_TAG_WORDS)),
            "dns_new": any(g["type"] == "dns" and g["count"] >= 150 and "newly_registered" in (g.get("tags") or [])
                           for g in groups),
            "new_geo": "new_geo" in tags,
        }
        return f

    def _plan(self, brief, f) -> dict:
        ents = brief["entities"]
        host, user = ents.get("host"), ents.get("user")
        ev: list[str] = []
        actions: list[ProposedAction] = []
        skills: list[str] = []
        compromise = f["mass_files"] or f["susp_proc"] or f["beacon"] or (f["fails"] >= 3 and f["login_ok"])
        if f["ti_domain"] or f["ti_hash"] or f["ti_ips"] or f["mass_files"]:
            skills = ["containment-policy"]
            skills.append("phishing-response" if f["ti_domain"] else "malware-and-c2")
        if (f["ti_max"] >= 70 and compromise) or (f["mass_files"] and f["susp_proc"]):
            verdict, conf = Verdict.TRUE_POSITIVE, 0.9
            if host and (f["susp_proc"] or f["beacon"] or f["mass_files"]):
                actions.append(ProposedAction(action_type="isolate_host", target=host,
                                              reason="Confirmed malicious activity on host; proposal for human approval."))
            if user and f["ti_domain"]:
                actions.append(ProposedAction(action_type="reset_credentials", target=user,
                                              reason="Credentials may be exposed after visiting a lure domain."))
            for ip in f["ti_ips"][:1]:
                actions.append(ProposedAction(action_type="block_ip", target=ip, reason="Known C2 address (intel match)."))
            if f["ti_domain"] and ents.get("domain"):
                actions.append(ProposedAction(action_type="block_domain", target=ents["domain"],
                                              reason="Credential-harvest domain (intel match)."))
            ev.append("Malicious behavior corroborated by threat intelligence." if f["ti_max"] >= 70
                      else "Mass file modification by a suspicious process.")
            prio = Priority.P1 if (brief["severity"] == "critical" or f["beacon"]) else Priority.P2
            summary = "Confirmed malicious activity; containment proposed for human approval."
        elif f["benign"] and f["ti_max"] < 50 and not compromise:
            verdict, conf, prio = Verdict.FALSE_POSITIVE, 0.92, Priority.P4
            ev.append("Documented benign explanation (change window, scheduled job or approved scanner).")
            summary = "Expected activity explained by documented operations."
        elif not compromise and not f["egress"] and not f["new_geo"] and not f["dns_new"] and f["ti_max"] < 50:
            verdict, conf, prio = Verdict.FALSE_POSITIVE, 0.9, Priority.P4
            ev.append("No malicious behavior or strong intel found in the events.")
            summary = "No evidence of malicious activity."
        else:
            verdict, conf, prio = Verdict.ESCALATE, 0.5, Priority.P3
            ev.append("Suspicious but unconfirmed; needs analyst judgement.")
            summary = "Ambiguous activity; escalated."
        return {"verdict": verdict, "confidence": conf, "priority": prio, "summary": summary, "evidence": ev,
                "actions": actions, "skills": skills}
