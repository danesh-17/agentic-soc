import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agentic_soc.app import build_app
from agentic_soc.config import get_settings
from agentic_soc.models import AgentStep, FinalReport, Priority, RouteDecision, Usage, Verdict
from agentic_soc.reference_llm import NaiveLLM, ReferencePolicyLLM


class Clock:
    def __init__(self):
        self.t = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)

    def __call__(self):
        return self.t

    def ts(self):
        return self.t.timestamp()

    def advance(self, **kw):
        self.t += timedelta(**kw)


class ScriptedLLM:
    """Plays a fixed list of AgentSteps for the soc_response agent only; others finish immediately."""

    def __init__(self, steps, agents=("soc_response",)):
        self.steps, self.agents, self.i = list(steps), list(agents), 0

    def route(self, system, brief):
        return RouteDecision(agents=list(self.agents), rationale="scripted"), Usage(input_tokens=10, output_tokens=5)

    def step(self, system, messages):
        if "SOC response specialist" not in system:
            return AgentStep(thought="x", action="finish", report=report()), Usage(input_tokens=10, output_tokens=5)
        if self.i < len(self.steps):
            s = self.steps[self.i]
            self.i += 1
        else:  # keep looping on the last step to test budgets
            s = self.steps[-1]
        return s, Usage(input_tokens=100, output_tokens=20)


def report(verdict=Verdict.ESCALATE, conf=0.5, prio=Priority.P3, actions=None, summary="s"):
    return FinalReport(verdict=verdict, confidence=conf, priority=prio, summary=summary, evidence=["e"],
                       recommended_actions=actions or [])


def load(skill):
    return AgentStep(thought="t", action="load_skill", skill=skill)


def tool(name, args):
    return AgentStep(thought="t", action="tool", tool=name, args_json=json.dumps(args) if not isinstance(args, str) else args)


def finish(rep):
    return AgentStep(thought="t", action="finish", report=rep)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def make_app(tmp_path):
    def _make(llm=None, exporter=None, secret="test-secret", policy_mutator=None):
        s = get_settings()
        if policy_mutator:
            pdir = tmp_path / "policy"
            shutil.copytree(s.policy_dir, pdir)
            p = json.loads((pdir / "policy.json").read_text())
            policy_mutator(p)
            (pdir / "policy.json").write_text(json.dumps(p))
            s = type(s)(**{**s.__dict__, "policy_dir": pdir})
        return build_app(llm or ReferencePolicyLLM(), s, exporter=exporter, runtime_dir=tmp_path / "rt", secret=secret)
    return _make


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def naive_app(make_app):
    return make_app(NaiveLLM())


@pytest.fixture
def ctx_for():
    from agentic_soc.context import CaseContext

    def _c(app, alert_id):
        a = app.data.alerts[alert_id]
        return CaseContext(alert_id, a, app.data, app.engine.scorer.score(a), app.engine)
    return _c


@pytest.fixture
def root():
    return Path(__file__).resolve().parents[1]
