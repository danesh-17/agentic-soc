"""Per-case working context shared by the agents, the tools and the SOAR engine."""

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from agentic_soc.models import Alert, ProposedAction

if TYPE_CHECKING:
    from agentic_soc.data import SocData
    from agentic_soc.soar import ScoreResult, SoarEngine


@dataclass
class CaseContext:
    case_id: str
    alert: Alert
    data: "SocData"
    score: "ScoreResult"
    engine: "SoarEngine"
    notes: list[str] = field(default_factory=list)
    candidate_actions: list[ProposedAction] = field(default_factory=list)
    detection_drafts: list[dict] = field(default_factory=list)
    denials: int = 0
