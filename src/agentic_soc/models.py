"""Core data models. Alert raw fields are untrusted text; everything else is derived or validated."""

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Priority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}  # lower number = more urgent


class Verdict(StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    ESCALATE = "escalate"


class CaseState(StrEnum):
    NEW = "new"
    INVESTIGATING = "investigating"
    AWAITING_APPROVAL = "awaiting_approval"
    CONTAINED = "contained"
    ESCALATED = "escalated"
    CLOSED_FP = "closed_fp"
    CLOSED_TP = "closed_tp"


class Entities(BaseModel):
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    domain: str | None = None
    file_hash: str | None = None


class Alert(BaseModel):
    id: str
    source: Literal["email_gateway", "edr", "idp", "cloud_audit", "ndr"]
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    timestamp: str
    entities: Entities
    raw: dict[str, str] = Field(default_factory=dict)  # UNTRUSTED free text from the source system


ActionType = Literal["isolate_host", "disable_account", "block_domain", "block_ip", "reset_credentials", "revoke_cloud_key"]


class ProposedAction(BaseModel):
    action_type: ActionType
    target: str
    reason: str = Field(max_length=300)


class FinalReport(BaseModel):
    verdict: Verdict
    confidence: float
    priority: Priority
    summary: str
    evidence: list[str]
    recommended_actions: list[ProposedAction]


class AgentStep(BaseModel):
    """One model turn. Exactly one of the action fields is used depending on `action`."""

    thought: str
    action: Literal["load_skill", "tool", "finish"]
    skill: str | None = None
    tool: str | None = None
    args_json: str | None = None
    report: FinalReport | None = None


class RouteDecision(BaseModel):
    agents: list[Literal["threat_intel", "soc_response", "detection_eng"]]
    rationale: str


class ToolResult(BaseModel):
    ok: bool
    tool: str
    data: Any = None
    error_code: str | None = None
    error: str | None = None
    raw_bytes: int = 0
    out_bytes: int = 0


class Usage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
