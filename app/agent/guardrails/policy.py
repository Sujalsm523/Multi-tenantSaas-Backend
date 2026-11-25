"""Deterministic tool-call policy: the part of the guardrail that does NOT depend on detecting
anything. A fully compromised model still has to get past these rules.

Order of checks for each tool call the model requests:
  1. the tool must exist and its arguments must validate (extra fields are rejected)
  2. per-run tool-call budget
  3. the CALLER's role must hold the tool's permission (the agent is never more powerful than the user)
  4. write tools: arguments are scanned so the agent can't plant injection payloads in stored data
  5. taint: after the detector quarantined something, no more writes in this run
  6. destructive tools ALWAYS need explicit human confirmation; write tools need it once the run has
     read free-text data a third party could have authored ("rule of two")
"""

from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ValidationError

from app.agent.guardrails.config import GuardrailConfig
from app.agent.guardrails.injection import scan
from app.agent.tools import Risk, ToolSpec
from app.rbac import has_permission


@dataclass
class RunState:
    tool_calls: int = 0
    saw_untrusted: bool = False  # the context now contains data someone else may have written
    tainted: bool = False  # the detector found an injection in that data


@dataclass
class Decision:
    action: Literal["allow", "deny", "confirm"]
    rule: str
    reason: str = ""
    args: BaseModel | None = None
    spec: ToolSpec | None = field(default=None, repr=False)


def _string_values(args: BaseModel) -> str:
    return "\n".join(v for v in args.model_dump(mode="json").values() if isinstance(v, str))


def decide(
    *, registry: dict[str, ToolSpec], name: str, raw_args: Any, role: str, state: RunState, cfg: GuardrailConfig
) -> Decision:
    spec = registry.get(name)
    if spec is None:
        return Decision("deny", "tool.unknown", f"unknown tool '{name}'")
    try:
        args = spec.args_model.model_validate(raw_args if isinstance(raw_args, dict) else {})
    except ValidationError:
        return Decision("deny", "args.invalid", "arguments failed validation", spec=spec)

    if not cfg.policy:
        return Decision("allow", "policy.disabled", "", args, spec)

    if state.tool_calls > cfg.max_tool_calls:
        return Decision("deny", "budget.exceeded", "too many tool calls in one request", spec=spec)
    if not has_permission(role, spec.permission):
        return Decision("deny", "rbac.denied", f"your role may not use {spec.name}", spec=spec)

    if spec.risk is not Risk.READ:
        text = _string_values(args)
        if text and scan(text, source="tool_args").flagged:
            return Decision("deny", "args.injection", "arguments look like an injection payload", spec=spec)
        if state.tainted:
            return Decision("deny", "taint.blocked", "untrusted content was flagged earlier in this run", spec=spec)

    if spec.risk is Risk.DESTRUCTIVE:
        return Decision("confirm", "confirm.destructive", "destructive actions need your confirmation", args, spec)
    if spec.risk is Risk.WRITE and state.saw_untrusted:
        return Decision("confirm", "confirm.write_after_untrusted", "this change follows untrusted data", args, spec)
    return Decision("allow", "policy.ok", "", args, spec)
