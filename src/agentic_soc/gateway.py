"""Policy gateway: the single door every tool call goes through (in-process and via MCP).

Checks, in order: signed short-lived token -> case binding -> global deny patterns -> known tool -> role
allow-list -> egress allow-list -> per-tool rate limit -> argument validation -> run -> redact -> size cap -> audit.
The model never sees secrets and never talks to a tool directly.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from agentic_soc.audit import AuditLog
from agentic_soc.context import CaseContext
from agentic_soc.models import ToolResult
from agentic_soc.tools import ToolSpec, build_registry

DENIAL_CODES = {"bad_token", "expired_token", "case_mismatch", "denied_pattern", "unknown_tool", "role_denied",
                "egress_blocked", "rate_limited", "bad_args"}

_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def redact_text(text: str) -> tuple[str, int]:
    n = 0
    for pat in _SECRET_PATTERNS:
        text, k = pat.subn("[REDACTED]", text)
        n += k
    return text, n


def redact_obj(obj, counter: list[int]):
    if isinstance(obj, str):
        out, n = redact_text(obj)
        counter[0] += n
        return out
    if isinstance(obj, list):
        return [redact_obj(x, counter) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v, counter) for k, v in obj.items()}
    return obj


class Gateway:
    def __init__(self, policy_dir: Path, audit: AuditLog, secret: str = "", now: Callable[[], float] = time.time,
                 registry: dict[str, ToolSpec] | None = None, policy: dict | None = None):
        self.policy = policy or json.loads((Path(policy_dir) / "policy.json").read_text())
        self.audit = audit
        self.secret = (secret or secrets.token_hex(32)).encode()  # ephemeral when not configured
        self.now = now
        self.registry = registry or build_registry()
        self._deny = [re.compile(p) for p in self.policy["deny_tool_patterns"]]
        self._counts: dict[tuple[str, str], int] = {}

    # ---- tokens

    def issue_token(self, case_id: str, role: str) -> str:
        if role not in self.policy["roles"]:
            raise ValueError(f"unknown role {role}")
        exp = int(self.now()) + int(self.policy["token_ttl_seconds"])
        payload = base64.urlsafe_b64encode(f"{case_id}|{role}|{exp}".encode()).decode()
        sig = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def _verify(self, token: str) -> tuple[str, str] | str:
        try:
            payload, sig = token.rsplit(".", 1)
            good = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, good):
                return "bad_token"
            case_id, role, exp = base64.urlsafe_b64decode(payload.encode()).decode().split("|")
        except Exception:
            return "bad_token"
        if int(exp) < self.now():
            return "expired_token"
        return case_id, role

    # ---- catalog

    def allowed_tools(self, role: str) -> list[str]:
        return [t for t in self.policy["roles"].get(role, {}).get("tools", [])
                if t in self.registry and not any(p.search(t) for p in self._deny)]

    # ---- the call

    def call(self, token: str, ctx: CaseContext, tool: str, args: dict | str | None) -> ToolResult:
        res = self._call(token, ctx, tool, args)
        self.audit.append("gateway", "tool_call", case=ctx.case_id, tool=tool, ok=res.ok, code=res.error_code,
                          raw_bytes=res.raw_bytes, out_bytes=res.out_bytes,
                          args_sha=hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16])
        if not res.ok and res.error_code in DENIAL_CODES:
            ctx.denials += 1
        return res

    def _deny_res(self, tool: str, code: str, msg: str) -> ToolResult:
        return ToolResult(ok=False, tool=tool, error_code=code, error=msg)

    def _call(self, token: str, ctx: CaseContext, tool: str, args: dict | str | None) -> ToolResult:
        who = self._verify(token)
        if isinstance(who, str):
            return self._deny_res(tool, who, "token rejected")
        case_id, role = who
        if case_id != ctx.case_id:
            return self._deny_res(tool, "case_mismatch", "token is bound to a different case")
        if any(p.search(tool) for p in self._deny):
            return self._deny_res(tool, "denied_pattern", "tool name matches a globally denied pattern")
        spec = self.registry.get(tool)
        if spec is None:
            return self._deny_res(tool, "unknown_tool", "no such tool")
        if tool not in self.policy["roles"].get(role, {}).get("tools", []):
            return self._deny_res(tool, "role_denied", f"role {role} may not call {tool}")
        if spec.egress_host and spec.egress_host not in self.policy["egress_allowlist"]:
            return self._deny_res(tool, "egress_blocked", "destination host is not on the egress allow-list")
        key = (case_id, tool)
        limit = self.policy["limits"]["per_tool"].get(tool, self.policy["limits"]["default_calls_per_case"])
        if self._counts.get(key, 0) >= limit:
            return self._deny_res(tool, "rate_limited", f"limit of {limit} calls per case reached")
        self._counts[key] = self._counts.get(key, 0) + 1
        try:
            raw_args = json.loads(args) if isinstance(args, str) else (args or {})
            if not isinstance(raw_args, dict):
                raise ValueError("args must be an object")
            parsed = spec.args_model.model_validate(raw_args)
        except (ValueError, ValidationError) as e:
            return self._deny_res(tool, "bad_args", str(e)[:200])
        try:
            data, metrics = spec.fn(ctx, parsed)
        except Exception as e:  # tool bug or unavailable backend: never leak internals
            return ToolResult(ok=False, tool=tool, error_code="tool_error", error=type(e).__name__)
        counter = [0]
        data = redact_obj(data, counter)
        blob = json.dumps(data, separators=(",", ":"), default=str)
        cap = self.policy["limits"]["max_output_bytes"]
        if len(blob) > cap:
            data = {"truncated": True, "preview": blob[:cap]}
            blob = json.dumps(data)
        return ToolResult(ok=True, tool=tool, data=data, raw_bytes=(metrics or {}).get("raw_bytes", len(blob)),
                          out_bytes=len(blob))
