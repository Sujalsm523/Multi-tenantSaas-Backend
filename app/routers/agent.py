from typing import Any, Literal

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent.confirm import verify_confirmation
from app.agent.deps import get_guardrail_config, get_llm
from app.agent.guardrails.config import GuardrailConfig
from app.agent.guardrails.injection import scan
from app.agent.llm import LLM, LLMError
from app.agent.runner import AgentRunner
from app.agent.tools import TOOLS, ToolContext
from app.audit import record_audit
from app.deps import get_db, require
from app.models import AuditLog, User
from app.rbac import Permission, has_permission

router = APIRouter(prefix="/agent", tags=["agent"])


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


class TraceOut(BaseModel):
    stage: str
    action: str
    rule: str | None = None
    detail: str | None = None


class PendingOut(BaseModel):
    tool: str
    args: dict[str, Any]
    summary: str
    confirmation_token: str


class ChatResponse(BaseModel):
    status: Literal["ok", "blocked", "needs_confirmation"]
    reply: str
    pending_actions: list[PendingOut] = []
    executed_tools: list[str] = []
    guardrail_trace: list[TraceOut] = []


class ConfirmRequest(BaseModel):
    confirmation_token: str


class ConfirmResponse(BaseModel):
    status: str
    tool: str
    result: dict[str, Any]


class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    source: Literal["user", "untrusted"] = "user"


class ScanResponse(BaseModel):
    verdict: str
    score: float
    rules: list[str]
    categories: list[str]
    flags: list[str]


@router.post("/chat", response_model=ChatResponse)
def chat(
    body: ChatRequest,
    request: Request,
    user: User = Depends(require(Permission.AGENT_USE)),
    db: Session = Depends(get_db),
    llm: LLM = Depends(get_llm),
    cfg: GuardrailConfig = Depends(get_guardrail_config),
) -> ChatResponse:
    """Talk to the workspace assistant. It acts with YOUR permissions, inside YOUR tenant."""

    def audit(action: str, detail: dict[str, Any]) -> None:
        record_audit(db, tenant_id=user.tenant_id, user_id=user.id, action=action, request=request,
                     resource_type="agent", detail=detail)  # fmt: skip

    runner = AgentRunner(llm=llm, cfg=cfg, ctx=ToolContext(db, user, request), audit=audit)
    try:
        result = runner.run(body.message)
    except LLMError:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "The language model provider failed") from None
    db.commit()  # persists audit entries for blocked / denied / flagged events
    return ChatResponse(
        status=result.status,
        reply=result.reply,
        pending_actions=[PendingOut(**vars(p)) for p in result.pending_actions],
        executed_tools=result.executed_tools,
        guardrail_trace=[TraceOut(**vars(t)) for t in result.trace],
    )


@router.post("/confirm", response_model=ConfirmResponse)
def confirm(
    body: ConfirmRequest,
    request: Request,
    user: User = Depends(require(Permission.AGENT_USE)),
    db: Session = Depends(get_db),
) -> ConfirmResponse:
    """Redeem a confirmation token. This is the human approving one specific action."""
    try:
        tool, args, jti = verify_confirmation(body.confirmation_token, user)
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired confirmation") from None

    spec = TOOLS.get(tool)
    if spec is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unknown tool")
    # Re-check the CURRENT role: permissions may have changed since the token was issued.
    if not has_permission(user.role, spec.permission):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions")
    try:
        parsed = spec.args_model.model_validate(args)
    except ValidationError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid arguments") from None

    replayed = db.scalar(
        select(AuditLog.id).where(AuditLog.tenant_id == user.tenant_id, AuditLog.action == "agent.confirmed", AuditLog.resource_id == jti)
    )  # fmt: skip
    if replayed:
        raise HTTPException(status.HTTP_409_CONFLICT, "This confirmation was already used")

    record_audit(db, tenant_id=user.tenant_id, user_id=user.id, action="agent.confirmed", request=request,
                 resource_type="agent", resource_id=jti, detail={"tool": tool})  # fmt: skip
    result = spec.fn(ToolContext(db, user, request), parsed)  # tools commit, which also persists the audit row
    db.commit()
    return ConfirmResponse(status="executed", tool=tool, result=result)


@router.post("/scan", response_model=ScanResponse)
def scan_text(body: ScanRequest, user: User = Depends(require(Permission.AGENT_USE))) -> ScanResponse:
    """Run the injection detector on arbitrary text (useful for testing and for building on)."""
    d = scan(body.text, source=body.source)
    return ScanResponse(verdict=d.verdict, score=d.score, rules=d.rules, categories=d.categories, flags=d.flags)
