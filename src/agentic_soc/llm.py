"""LLM interface. The agents depend only on this protocol, so tests use scripted models and production uses Claude."""

from typing import Protocol

from agentic_soc.config import Settings
from agentic_soc.models import AgentStep, RouteDecision, Usage


class LLMError(Exception):
    pass


class LLM(Protocol):
    def route(self, system: str, brief: str) -> tuple[RouteDecision, Usage]: ...

    def step(self, system: str, messages: list[dict]) -> tuple[AgentStep, Usage]: ...


class ClaudeLLM:
    """Claude through langchain-anthropic with schema-constrained output. Not exercised by the offline tests."""

    def __init__(self, settings: Settings):
        if not settings.anthropic_api_key:
            raise LLMError("ANTHROPIC_API_KEY is not set")
        from langchain_anthropic import ChatAnthropic

        self._chat = ChatAnthropic(model=settings.anthropic_model, api_key=settings.anthropic_api_key,  # type: ignore[arg-type]
                                   max_tokens=2000, timeout=60, max_retries=2)
        self._method = settings.structured_method

    def _invoke(self, schema, system: str, messages: list[dict]):
        from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

        lc = [SystemMessage(content=system)]
        lc += [HumanMessage(content=m["content"]) if m["role"] == "user" else AIMessage(content=m["content"])
               for m in messages]
        try:
            out = self._chat.with_structured_output(schema, method=self._method, include_raw=True).invoke(lc)
        except Exception as e:
            raise LLMError(type(e).__name__) from e
        parsed, raw = out.get("parsed"), out.get("raw")
        if parsed is None:
            raise LLMError("unparseable model output")
        um = getattr(raw, "usage_metadata", None) or {}
        return parsed, Usage(input_tokens=um.get("input_tokens", 0), output_tokens=um.get("output_tokens", 0))

    def route(self, system: str, brief: str) -> tuple[RouteDecision, Usage]:
        return self._invoke(RouteDecision, system, [{"role": "user", "content": brief}])

    def step(self, system: str, messages: list[dict]) -> tuple[AgentStep, Usage]:
        return self._invoke(AgentStep, system, messages)
