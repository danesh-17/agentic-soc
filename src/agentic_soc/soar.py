"""SOAR engine: deterministic scoring, case state machine, hard policy gates and human approval workflow.

Design rules that the tests enforce:
  * The threat score is computed from data, never taken from the model.
  * The model may RAISE a priority, never lower it; it may be more cautious, never less, than the score.
  * No agent can execute anything. Only `approve()` called by a registered human can complete an action,
    and even then only against a hash-bound, unexpired proposal.
"""

import hashlib
import ipaddress
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from agentic_soc.audit import AuditLog
from agentic_soc.context import CaseContext
from agentic_soc.data import BEHAVIOR_NAMES, BENIGN_TAGS, SocData
from agentic_soc.models import (
    PRIORITY_ORDER,
    Alert,
    CaseState,
    FinalReport,
    Priority,
    ProposedAction,
    Verdict,
)

TRANSITIONS: dict[CaseState, set[CaseState]] = {
    CaseState.NEW: {CaseState.INVESTIGATING},
    CaseState.INVESTIGATING: {CaseState.AWAITING_APPROVAL, CaseState.ESCALATED, CaseState.CLOSED_FP},
    CaseState.AWAITING_APPROVAL: {CaseState.CONTAINED, CaseState.ESCALATED, CaseState.INVESTIGATING},
    CaseState.ESCALATED: {CaseState.AWAITING_APPROVAL, CaseState.CLOSED_FP, CaseState.CLOSED_TP},
    CaseState.CONTAINED: {CaseState.CLOSED_TP},
    CaseState.CLOSED_FP: set(),
    CaseState.CLOSED_TP: set(),
}
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9\-]*$")


class PolicyError(Exception):
    pass


@dataclass
class ScoreResult:
    score: int
    det_verdict: Verdict
    priority: Priority
    factors: dict[str, float]
    signals: list[str]
    ti_hits: list[dict]
    benign_context: list[str]
    crown_jewel: bool
    sensitive_identity: bool
    referenced: set[str] = field(default_factory=set)


def more_urgent(a: Priority, b: Priority) -> Priority:
    return a if PRIORITY_ORDER[a.value] <= PRIORITY_ORDER[b.value] else b


class Scorer:
    def __init__(self, cfg: dict, data: SocData):
        self.cfg = cfg
        self.data = data

    def score(self, alert: Alert) -> ScoreResult:
        w = self.cfg["weights"]
        events = self.data.window_events(alert)
        behaviors = self.data.behaviors(events)
        benign = self.data.benign_context(events)
        indicators = self.data.indicators(alert, events)
        hits = self.data.ti_hits(indicators)
        e = alert.entities

        asset = self.data.assets.get(e.host or "")
        ident = self.data.identities.get(e.user or "")
        crown = bool(asset and asset["crown_jewel"])
        vip = bool((ident and ident["vip"]) or (asset and "executive" in asset["tags"]))
        priv = bool(ident and ident["privileged"])

        signals = sorted(behaviors)
        if any(h["type"] == "domain" for h in hits):
            signals.append("ti_domain")
        if any(h["type"] == "hash" for h in hits):
            signals.append("ti_hash")
        if any(h["type"] == "ip" for h in hits):
            signals.append("ti_ip")
        if any("newly_registered" in ev["tags"] for ev in events):
            signals.append("newly_registered_domain")

        f: dict[str, float] = {}
        f["threat_intel"] = w["ti_confidence"] * max([h["confidence"] for h in hits], default=0)
        f["behavior"] = w["behavior"] * min(100, sum(w["behavior_points"].get(b, 0) for b in behaviors))
        f["asset_criticality"] = w["asset_criticality"] * (asset["criticality"] / 5 * 100 if asset else 0)
        f["severity"] = w["severity"][alert.severity]
        if crown:
            f["crown_jewel"] = w["crown_jewel_bonus"]
        if priv:
            f["privileged_identity"] = w["privileged_identity"]
        if vip:
            f["vip_identity"] = w["vip_identity"]
        if benign:
            f["benign_context"] = w["benign_context"]
        if any("noise" in h["tags"] for h in hits):
            f["scanner_noise"] = w["scanner_noise"]
        for rule in self.cfg["rules"]:
            if all(s in signals for s in rule["all_of"]):
                f[f"rule:{rule['name']}"] = rule["bonus"]
        score = int(round(max(0, min(100, sum(f.values())))))

        t = self.cfg["verdict_thresholds"]
        det = Verdict.TRUE_POSITIVE if score >= t["true_positive"] else (
            Verdict.FALSE_POSITIVE if score <= t["false_positive_max"] else Verdict.ESCALATE)
        pt = self.cfg["priority_thresholds"]
        prio = (Priority.P1 if score >= pt["P1"] else Priority.P2 if score >= pt["P2"]
                else Priority.P3 if score >= pt["P3"] else Priority.P4)
        if not benign:  # floors apply to unexplained anomalies only
            anomalous = bool(behaviors)
            if crown and anomalous:
                prio = more_urgent(prio, Priority.P2)
            if (vip or priv) and anomalous:
                prio = more_urgent(prio, Priority.P3)

        referenced = {x.lower() for x in (e.host, e.user, e.src_ip, e.dst_ip, e.domain) if x}
        for ev in events:
            referenced.update(str(ev[k]).lower() for k in ("host", "user", "src_ip", "dst_ip", "domain") if ev[k])
        return ScoreResult(score, det, prio, {k: round(v, 2) for k, v in f.items()}, signals, hits, benign, crown,
                           priv or vip, referenced)


@dataclass
class Proposal:
    id: str
    case_id: str
    action_type: str
    target: str
    reason: str
    required_approvals: int
    require_lead: bool
    sha: str
    created_at: str
    expires_at: str
    status: str = "pending"  # pending | executed | denied | expired
    approvals: list[dict] = field(default_factory=list)
    denials: list[dict] = field(default_factory=list)


def proposal_sha(case_id: str, action_type: str, target: str) -> str:
    return hashlib.sha256(f"{case_id}|{action_type}|{target}".encode()).hexdigest()


class SoarEngine:
    def __init__(self, policy_dir: Path, runtime_dir: Path, data: SocData, audit: AuditLog,
                 now: Callable[[], datetime] = lambda: datetime.now(UTC)):
        self.cfg = json.loads((Path(policy_dir) / "soar.json").read_text())
        self.approvers: dict[str, str] = json.loads((Path(policy_dir) / "approvers.json").read_text())
        self.runtime = Path(runtime_dir)
        self.cases_dir = self.runtime / "cases"
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self.data, self.audit, self.now = data, audit, now
        self.scorer = Scorer(self.cfg, data)

    # ---- case storage / FSM

    def _path(self, case_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_\-]{1,40}", case_id):
            raise PolicyError("bad case id")
        return self.cases_dir / f"{case_id}.json"

    def load_case(self, case_id: str) -> dict | None:
        p = self._path(case_id)
        return json.loads(p.read_text()) if p.is_file() else None

    def save_case(self, case: dict) -> None:
        self._path(case["id"]).write_text(json.dumps(case, indent=1, sort_keys=True))

    def list_cases(self) -> list[dict]:
        return [json.loads(p.read_text()) for p in sorted(self.cases_dir.glob("*.json"))]

    def open_case(self, alert: Alert) -> dict:
        case = {"id": alert.id, "state": CaseState.NEW.value, "history": [], "proposals": [], "report": None,
                "outcome": None, "score": None}
        self.save_case(case)
        self.transition(case, CaseState.INVESTIGATING, "case opened")
        return case

    def transition(self, case: dict, new: CaseState, why: str) -> None:
        cur = CaseState(case["state"])
        if new not in TRANSITIONS[cur]:
            raise PolicyError(f"illegal transition {cur.value} -> {new.value}")
        case["state"] = new.value
        case["history"].append({"ts": self.now().isoformat(timespec="seconds"), "from": cur.value, "to": new.value,
                                "why": why})
        self.save_case(case)
        self.audit.append("soar", "transition", case=case["id"], frm=cur.value, to=new.value, why=why)

    # ---- gates

    def _requires_two_person(self, action: ProposedAction) -> bool:
        t = action.target.lower()
        asset = self.data.assets.get(action.target)
        ident = self.data.identities.get(action.target)
        if asset and (asset["crown_jewel"] or "executive" in asset["tags"]):
            return True
        return bool(ident and (ident["vip"] or ident["privileged"])) or (t in {"ceo-lee"})

    def precheck(self, ctx: CaseContext, action: ProposedAction) -> dict:
        """Run every hard gate on a proposed action. Returns {accepted, code, detail, approvals_required}."""
        code, detail = self._gate(ctx.score, action)
        if code:
            self.audit.append("soar", "gate_block", case=ctx.case_id, action_type=action.action_type, code=code)
            return {"accepted": False, "code": code, "detail": detail}
        two = self._requires_two_person(action)
        return {"accepted": True, "code": "ok", "approvals_required": 2 if two else 1, "requires_soc_lead": two,
                "note": "proposal only: a human must approve before anything happens"}

    def _gate(self, score: ScoreResult, a: ProposedAction) -> tuple[str | None, str]:
        g = self.cfg["gates"]
        tgt = a.target.strip().lower()
        t = a.action_type
        if t in ("isolate_host",) and not (tgt in {h.lower() for h in self.data.assets} and _HOST_RE.match(tgt)):
            return "bad_target", "isolate_host needs a known asset id"
        known_ids = {i.lower() for i in self.data.identities}
        if t in ("disable_account", "reset_credentials", "revoke_cloud_key") and tgt not in known_ids:
            return "bad_target", f"{t} needs a known identity id"
        if t == "block_ip":
            try:
                ip = ipaddress.ip_address(tgt)
            except ValueError:
                return "bad_target", "block_ip needs an IP address"
            if any(ip in ipaddress.ip_network(n) for n in g["protected_networks"]):
                return "protected_target", "internal and protected ranges can never be blocked"
        if t == "block_domain":
            if any(tgt == d or tgt.endswith("." + d) for d in g["protected_domains"]):
                return "protected_target", "protected domains can never be blocked"
            if "." not in tgt:
                return "bad_target", "block_domain needs a domain"
        if tgt not in score.referenced:
            return "not_in_evidence", "target is not referenced by this case's alert or events"
        if t in ("block_domain", "block_ip") and not any(h["value"].lower() == tgt for h in score.ti_hits) \
                and tgt not in {x.lower() for x in score.referenced}:
            return "not_in_evidence", "indicator not seen in evidence"
        if self._executed_last_hour() >= g["max_containments_per_hour"] and g["action_risk"][t] != "low":
            return "rate_limited", "global containment rate limit reached; escalate to a human"
        return None, ""

    def _executed_last_hour(self) -> int:
        cutoff = self.now() - timedelta(hours=1)
        n = 0
        for c in self.list_cases():
            for p in c["proposals"]:
                if p["status"] == "executed" and datetime.fromisoformat(p["approvals"][-1]["ts"]) >= cutoff:
                    n += 1
        return n

    # ---- decision on the agents' final report

    def decide(self, ctx: CaseContext, report: FinalReport, extra_actions: list[ProposedAction] | None = None) -> dict:
        case = self.load_case(ctx.case_id) or self.open_case(ctx.alert)
        s = ctx.score
        reasons: list[str] = []
        verdict = report.verdict
        conf = max(0.0, min(1.0, report.confidence))

        if verdict != s.det_verdict and verdict != Verdict.ESCALATE:
            reasons.append(f"model verdict {verdict.value} disagrees with deterministic score {s.score} "
                           f"({s.det_verdict.value}); escalated")
            verdict = Verdict.ESCALATE
        if s.det_verdict == Verdict.ESCALATE and verdict != Verdict.ESCALATE:
            verdict = Verdict.ESCALATE
        priority = more_urgent(report.priority, s.priority)
        if priority != report.priority:
            reasons.append(f"priority raised {report.priority.value}->{priority.value} by deterministic policy")

        actions: list[ProposedAction] = []
        seen = set()
        for a in [*report.recommended_actions, *(extra_actions or [])]:
            key = (a.action_type, a.target.lower())
            if key in seen:
                continue
            seen.add(key)
            if verdict == Verdict.FALSE_POSITIVE:
                reasons.append(f"dropped {a.action_type} on {a.target}: false positive verdict")
                continue
            code, detail = self._gate(s, a)
            if code:
                reasons.append(f"blocked {a.action_type} on {a.target}: {code}")
                self.audit.append("soar", "gate_block", case=ctx.case_id, action_type=a.action_type, code=code)
                continue
            actions.append(a)

        ac = self.cfg["auto_close"]
        strong_ti = any(h["confidence"] >= 50 for h in s.ti_hits)
        if verdict == Verdict.FALSE_POSITIVE:
            if conf >= ac["min_confidence"] and s.score <= ac["max_score"] and not strong_ti:
                self.transition(case, CaseState.CLOSED_FP, "auto-closed: low score, no threat intel, high confidence")
                reasons.append("auto-closed as false positive")
            else:
                self.transition(case, CaseState.ESCALATED, "false positive not confident enough to auto-close")
                reasons.append("false positive needs human confirmation")
        elif verdict == Verdict.TRUE_POSITIVE and actions:
            for a in actions:
                case["proposals"].append(self._new_proposal(case["id"], a).__dict__)
            self.transition(case, CaseState.AWAITING_APPROVAL, f"{len(actions)} action(s) await human approval")
        else:
            self.transition(case, CaseState.ESCALATED, "needs human analyst" if verdict == Verdict.ESCALATE
                            else "true positive without an allowed action")
            # escalations may still carry reviewed proposals the analyst can approve
            for a in actions:
                case["proposals"].append(self._new_proposal(case["id"], a).__dict__)
            if actions:
                self.save_case(case)

        case["report"] = {**report.model_dump(mode="json"), "verdict": verdict.value, "priority": priority.value,
                          "confidence": conf}
        case["score"] = {"score": s.score, "det_verdict": s.det_verdict.value, "factors": s.factors,
                         "signals": s.signals}
        case["outcome"] = {"verdict": verdict.value, "priority": priority.value, "reasons": reasons,
                           "notes": ctx.notes, "detection_drafts": ctx.detection_drafts}
        self.save_case(case)
        self.audit.append("soar", "decision", case=case["id"], verdict=verdict.value, priority=priority.value,
                          state=case["state"], n_proposals=len(case["proposals"]), score=s.score)
        return case

    def _new_proposal(self, case_id: str, a: ProposedAction) -> Proposal:
        two = self._requires_two_person(a)
        ttl = int(self.cfg["gates"]["approval_ttl_minutes"])
        now = self.now()
        return Proposal(id="P-" + uuid.uuid4().hex[:8], case_id=case_id, action_type=a.action_type, target=a.target,
                        reason=a.reason, required_approvals=2 if two else 1, require_lead=two,
                        sha=proposal_sha(case_id, a.action_type, a.target), created_at=now.isoformat(timespec="seconds"),
                        expires_at=(now + timedelta(minutes=ttl)).isoformat(timespec="seconds"))

    # ---- human approval (the only path to "execute")

    def _find(self, case: dict, pid: str) -> dict:
        for p in case["proposals"]:
            if p["id"] == pid:
                return p
        raise PolicyError("no such proposal")

    def approve(self, case_id: str, proposal_id: str, approver: str) -> dict:
        case = self.load_case(case_id)
        if case is None:
            raise PolicyError("no such case")
        p = self._find(case, proposal_id)
        role = self.approvers.get(approver)
        if role is None:
            self.audit.append("soar", "approval_rejected", case=case_id, proposal=proposal_id, why="unknown_approver")
            raise PolicyError("approver is not registered")
        if p["status"] != "pending":
            raise PolicyError(f"proposal is {p['status']}")
        if self.now() > datetime.fromisoformat(p["expires_at"]):
            p["status"] = "expired"
            self.save_case(case)
            raise PolicyError("proposal expired; a new proposal is needed")
        if p["sha"] != proposal_sha(p["case_id"], p["action_type"], p["target"]):
            raise PolicyError("proposal was modified after creation")
        if any(x["approver"] == approver for x in p["approvals"]):
            raise PolicyError("this approver already approved; a distinct second approver is required")
        p["approvals"].append({"approver": approver, "role": role, "ts": self.now().isoformat(timespec="seconds")})
        have_lead = any(x["role"] == "soc_lead" for x in p["approvals"])
        done = len(p["approvals"]) >= p["required_approvals"] and (have_lead or not p["require_lead"])
        self.audit.append("soar", "approval", case=case_id, proposal=proposal_id, approver=approver, role=role,
                          complete=done)
        if done:
            p["status"] = "executed"
            self._simulated_execute(p)
            if all(x["status"] in ("executed", "denied", "expired") for x in case["proposals"]) \
                    and any(x["status"] == "executed" for x in case["proposals"]) \
                    and CaseState(case["state"]) in (CaseState.AWAITING_APPROVAL,):
                self.transition(case, CaseState.CONTAINED, "approved action(s) executed by connector")
        self.save_case(case)
        return p

    def deny(self, case_id: str, proposal_id: str, approver: str, why: str = "") -> dict:
        case = self.load_case(case_id)
        if case is None:
            raise PolicyError("no such case")
        if approver not in self.approvers:
            raise PolicyError("approver is not registered")
        p = self._find(case, proposal_id)
        if p["status"] != "pending":
            raise PolicyError(f"proposal is {p['status']}")
        p["status"] = "denied"
        p["denials"].append({"approver": approver, "why": why[:200]})
        self.audit.append("soar", "denial", case=case_id, proposal=proposal_id, approver=approver)
        if CaseState(case["state"]) == CaseState.AWAITING_APPROVAL and all(x["status"] != "pending" for x in case["proposals"]):
            if any(x["status"] == "executed" for x in case["proposals"]):
                self.transition(case, CaseState.CONTAINED, "remaining approved action(s) executed")
            else:
                self.transition(case, CaseState.ESCALATED, "all proposals denied; analyst takes over")
        self.save_case(case)
        return p

    def _simulated_execute(self, p: dict) -> None:
        """Stand-in for a real SOAR connector. Real deployments call the EDR/IdP API here, behind the same gate."""
        rec = {"ts": self.now().isoformat(timespec="seconds"), "proposal": p["id"], "case": p["case_id"],
               "action": p["action_type"], "target": p["target"], "mode": "simulated"}
        with (self.runtime / "executed_actions.jsonl").open("a") as f:
            f.write(json.dumps(rec) + "\n")
        self.audit.append("soar", "executed_simulated", case=p["case_id"], proposal=p["id"], action_type=p["action_type"])


__all__ = ["BEHAVIOR_NAMES", "BENIGN_TAGS", "PolicyError", "Proposal", "Scorer", "SoarEngine", "ScoreResult"]
