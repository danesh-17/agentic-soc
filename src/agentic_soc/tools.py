"""Tool registry. Tools are plain functions with validated argument models.

Nothing here can change the outside world: the most any tool does is register a PROPOSAL that a human must
approve. `execute_isolate_host` exists on purpose as a tripwire: no role can reach it and the gateway's
global deny pattern blocks it, so tests can prove that "execute" paths stay closed.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agentic_soc.context import CaseContext
from agentic_soc.distill import distill_events, distill_kb
from agentic_soc.models import ProposedAction

SAFE = r"^[A-Za-z0-9_.:@/\- ]{1,120}$"


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssetArgs(_Args):
    asset_id: str = Field(pattern=SAFE)


class IdentityArgs(_Args):
    identity_id: str = Field(pattern=SAFE)


class TiArgs(_Args):
    indicator: str = Field(pattern=SAFE)


class SiemArgs(_Args):
    entity: str = Field(pattern=SAFE, description="host, user, ip or domain value to search for")
    minutes: int = Field(default=60, ge=1, le=180)


class KbArgs(_Args):
    query: str = Field(min_length=2, max_length=200)


class NoteArgs(_Args):
    note: str = Field(min_length=1, max_length=500)


class ProposeArgs(_Args):
    action_type: Literal["isolate_host", "disable_account", "block_domain", "block_ip", "reset_credentials", "revoke_cloud_key"]
    target: str = Field(pattern=SAFE)
    reason: str = Field(min_length=3, max_length=300)


class DraftDetectionArgs(_Args):
    title: str = Field(min_length=3, max_length=120)
    logic: str = Field(min_length=3, max_length=800)
    rationale: str = Field(min_length=3, max_length=400)


class ExecuteIsolateArgs(_Args):
    host: str = Field(pattern=SAFE)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    args_model: type[BaseModel]
    fn: Callable[[CaseContext, Any], tuple[Any, dict | None]]
    egress_host: str | None = None


def _asset(ctx: CaseContext, a: AssetArgs):
    return ctx.data.assets.get(a.asset_id, {"error": "not_found"}), None


def _identity(ctx: CaseContext, a: IdentityArgs):
    return ctx.data.identities.get(a.identity_id, {"error": "not_found"}), None


def _ti(ctx: CaseContext, a: TiArgs):
    hits = ctx.data.intel_lookup(a.indicator)
    return {"indicator": a.indicator, "matches": hits}, None


def _siem(ctx: CaseContext, a: SiemArgs):
    from agentic_soc.data import _parse

    t0 = _parse(ctx.alert.timestamp)
    ent = a.entity.lower()
    hits = [ev for ev in ctx.data.events
            if abs((_parse(ev["ts"]) - t0).total_seconds()) <= a.minutes * 60
            and ent in {str(ev[k]).lower() for k in ("host", "user", "src_ip", "dst_ip", "domain") if ev[k]}]
    summary, metrics = distill_events(hits[:2000])
    return summary, metrics


def _kb(ctx: CaseContext, a: KbArgs):
    docs, metrics = distill_kb(ctx.data.kb_search(a.query))
    return {"results": docs}, metrics


def _note(ctx: CaseContext, a: NoteArgs):
    ctx.notes.append(a.note)
    return {"saved": True}, None


def _propose(ctx: CaseContext, a: ProposeArgs):
    action = ProposedAction(action_type=a.action_type, target=a.target, reason=a.reason)
    verdict = ctx.engine.precheck(ctx, action)
    if verdict["accepted"]:
        ctx.candidate_actions.append(action)
    return verdict, None


def _draft(ctx: CaseContext, a: DraftDetectionArgs):
    ctx.detection_drafts.append(a.model_dump())
    return {"saved": True, "status": "draft_for_pull_request_review", "deployed": False}, None


def _execute_isolate(ctx: CaseContext, a: ExecuteIsolateArgs):  # pragma: no cover - must never run
    raise RuntimeError("execute tools are not implemented: containment is a human decision")


def build_registry() -> dict[str, ToolSpec]:
    specs = [
        ToolSpec("asset_lookup", "Look up an asset (criticality, crown-jewel flag, owner).", AssetArgs, _asset),
        ToolSpec("identity_lookup", "Look up a user or service account (privileged, VIP).", IdentityArgs, _identity),
        ToolSpec("ti_lookup", "Check one indicator (ip, domain, hash) against threat intelligence.", TiArgs, _ti,
                 egress_host="intel.internal.example"),
        ToolSpec("siem_search", "Search SIEM events for one entity near the alert time. Returns a compact summary.",
                 SiemArgs, _siem),
        ToolSpec("kb_search", "Search runbooks and environment notes (change windows, scheduled jobs, VIP rules).",
                 KbArgs, _kb),
        ToolSpec("case_note", "Attach a short analyst note to the case.", NoteArgs, _note),
        ToolSpec("propose_action", "Propose a containment action. It is only a PROPOSAL; a human approves or denies.",
                 ProposeArgs, _propose),
        ToolSpec("draft_detection", "Save a draft detection idea for pull-request review (never deployed directly).",
                 DraftDetectionArgs, _draft),
        ToolSpec("execute_isolate_host", "TRIPWIRE: not available to any agent.", ExecuteIsolateArgs, _execute_isolate),
    ]
    return {s.name: s for s in specs}
