"""Composition root: wires settings, data, gateway, SOAR, telemetry and the coordinator together."""

from dataclasses import dataclass
from pathlib import Path

from opentelemetry.sdk.trace.export import SpanExporter

from agentic_soc.audit import AuditLog
from agentic_soc.config import Settings, get_settings
from agentic_soc.coordinator import Coordinator
from agentic_soc.data import SocData
from agentic_soc.gateway import Gateway
from agentic_soc.llm import LLM
from agentic_soc.skills import SkillStore
from agentic_soc.soar import SoarEngine
from agentic_soc.telemetry import CostLedger, Telemetry


@dataclass
class App:
    settings: Settings
    data: SocData
    audit: AuditLog
    gateway: Gateway
    skills: SkillStore
    engine: SoarEngine
    ledger: CostLedger
    telemetry: Telemetry
    coordinator: Coordinator


def build_app(llm: LLM, settings: Settings | None = None, exporter: SpanExporter | None = None,
              runtime_dir: Path | None = None, secret: str | None = None) -> App:
    import json

    s = settings or get_settings()
    rt = Path(runtime_dir or s.runtime_dir)
    rt.mkdir(parents=True, exist_ok=True)
    data = SocData(s.data_dir)
    audit = AuditLog(rt / "audit.jsonl")
    gw = Gateway(s.policy_dir, audit, secret=secret if secret is not None else s.gateway_secret)
    skills = SkillStore(s.skills_dir)
    engine = SoarEngine(s.policy_dir, rt, data, audit)
    bud = json.loads((s.policy_dir / "policy.json").read_text())["budgets"]
    ledger = CostLedger(s.policy_dir / "pricing.json", s.anthropic_model, rt / "cost.jsonl",
                        bud["max_usd_per_case"], bud["max_tokens_per_case"])
    tel = Telemetry(exporter)
    coord = Coordinator(llm, gw, skills, engine, ledger, tel, audit, max_steps=bud["max_steps_per_agent"],
                        max_denied=gw.policy["max_denied_calls_before_abort"])
    return App(s, data, audit, gw, skills, engine, ledger, tel, coord)
