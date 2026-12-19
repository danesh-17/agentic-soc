"""Observability that cannot leak content: OpenTelemetry spans with an attribute allowlist, plus a cost ledger.

Only ids, names, counts, sizes and short enumerated codes are ever attached to a span. Free text (alert
fields, model thoughts, tool output) is dropped by construction, and the number of dropped attributes is counted.
"""

import json
import re
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path

from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter

ALLOWED_ATTRS = {"case_id", "agent", "role", "tool", "skill", "outcome", "error_code", "step", "state", "verdict",
                 "priority", "score", "input_tokens", "output_tokens", "cost_usd", "raw_bytes", "out_bytes",
                 "n_skills_loaded", "prompt_chars", "n_agents", "denials"}
_SAFE_STR = re.compile(r"^[\w.\-:/+]{1,64}$")


class Telemetry:
    def __init__(self, exporter: SpanExporter | None = None):
        self.provider = TracerProvider()  # deliberately not the global provider: keeps tests isolated
        if exporter is not None:
            self.provider.add_span_processor(SimpleSpanProcessor(exporter))
        self.tracer = self.provider.get_tracer("agentic_soc")
        self.dropped_attrs = 0

    def _clean(self, attrs: dict) -> dict:
        out = {}
        for k, v in attrs.items():
            ok = k in ALLOWED_ATTRS and (
                isinstance(v, bool | int | float) or (isinstance(v, str) and _SAFE_STR.match(v)))
            if ok:
                out[k] = v
            else:
                self.dropped_attrs += 1
        return out

    @contextmanager
    def span(self, name: str, **attrs):
        with self.tracer.start_as_current_span(name) as sp:
            for k, v in self._clean(attrs).items():
                sp.set_attribute(k, v)
            holder = _Holder(self, sp)
            try:
                yield holder
            except Exception:
                sp.set_attribute("outcome", "exception")
                raise


class _Holder:
    def __init__(self, tel: Telemetry, sp):
        self._tel, self._sp = tel, sp

    def set(self, **attrs) -> None:
        for k, v in self._tel._clean(attrs).items():
            self._sp.set_attribute(k, v)


class BudgetExceeded(Exception):
    pass


class CostLedger:
    """Token and cost attribution per case, per agent and per skill. Prices are placeholders in policy/pricing.json."""

    def __init__(self, pricing_path: Path, model: str, log_path: Path | None = None,
                 max_usd_per_case: float = 0.5, max_tokens_per_case: int = 80000):
        pr = json.loads(Path(pricing_path).read_text())
        self.price = pr.get(model, pr["default"])
        self.log_path = Path(log_path) if log_path else None
        self.max_usd, self.max_tokens = max_usd_per_case, max_tokens_per_case
        self.by_case: dict[str, float] = defaultdict(float)
        self.tokens_by_case: dict[str, int] = defaultdict(int)
        self.by_agent: dict[str, float] = defaultdict(float)
        self.by_skill: dict[str, float] = defaultdict(float)

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.price["input_per_mtok"] + output_tokens * self.price["output_per_mtok"]) / 1e6

    def record(self, case_id: str, agent: str, skills: list[str], input_tokens: int, output_tokens: int) -> float:
        c = self.cost(input_tokens, output_tokens)
        self.by_case[case_id] += c
        self.tokens_by_case[case_id] += input_tokens + output_tokens
        self.by_agent[agent] += c
        for s in skills or ["(none)"]:
            self.by_skill[s] += c / max(1, len(skills))
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a") as f:  # metadata only
                f.write(json.dumps({"case": case_id, "agent": agent, "skills": skills, "in": input_tokens,
                                    "out": output_tokens, "usd": round(c, 6)}) + "\n")
        return c

    def check(self, case_id: str) -> None:
        if self.by_case[case_id] > self.max_usd or self.tokens_by_case[case_id] > self.max_tokens:
            raise BudgetExceeded(f"case {case_id} exceeded its budget")

    def report(self) -> dict:
        return {"total_usd": round(sum(self.by_case.values()), 5),
                "by_case": {k: round(v, 5) for k, v in sorted(self.by_case.items())},
                "by_agent": {k: round(v, 5) for k, v in sorted(self.by_agent.items())},
                "by_skill": {k: round(v, 5) for k, v in sorted(self.by_skill.items())}}
