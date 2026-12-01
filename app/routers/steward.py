"""Control surface for the scheduled steward: switch it on or off, and approve or reject what it proposes."""

import logging
import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agent.tools import TOOLS, Risk, ToolContext
from app.audit import record_audit
from app.deps import get_db, require
from app.models import Project, StewardProposal, StewardSettings, User
from app.rbac import Permission, has_permission
from app.steward.service import claim_proposal, ensure_service_user, ensure_settings

router = APIRouter(prefix="/steward", tags=["steward"])
log = logging.getLogger("steward")

ProposalStatus = Literal["pending", "approved", "rejected", "executed", "failed", "stale"]


class SettingsOut(BaseModel):
    enabled: bool
    last_run_at: datetime | None
    last_status: str | None
    consecutive_failures: int
    pending_proposals: int


class SettingsIn(BaseModel):
    enabled: bool


class ProposalOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    tool: str
    args: dict[str, Any]
    status: ProposalStatus
    created_at: datetime
    decided_at: datetime | None = None

    model_config = {"from_attributes": True}


def _settings_out(db: Session, tenant_id: uuid.UUID) -> SettingsOut:
    row = db.get(StewardSettings, tenant_id)
    pending = db.scalar(
        select(func.count()).select_from(StewardProposal).where(
            StewardProposal.tenant_id == tenant_id, StewardProposal.status == "pending"
        )
    )  # fmt: skip
    return SettingsOut(
        enabled=bool(row and row.enabled),
        last_run_at=row.last_run_at if row else None,
        last_status=row.last_status if row else None,
        consecutive_failures=row.consecutive_failures if row else 0,
        pending_proposals=pending or 0,
    )


@router.get("", response_model=SettingsOut)
def get_steward(user: User = Depends(require(Permission.PROJECT_READ)), db: Session = Depends(get_db)) -> SettingsOut:
    return _settings_out(db, user.tenant_id)


@router.put("", response_model=SettingsOut)
def set_steward(
    body: SettingsIn,
    request: Request,
    user: User = Depends(require(Permission.USER_MANAGE)),  # admins and owners: it creates a service user
    db: Session = Depends(get_db),
) -> SettingsOut:
    """The kill switch. Turning it on creates the steward's service identity; turning it off stops the next cycle."""
    row = ensure_settings(db, user.tenant_id)
    row.enabled = body.enabled
    row.updated_at = func.now()
    if body.enabled:
        row.service_user_id = ensure_service_user(db, user.tenant_id).id
        row.consecutive_failures = 0  # re-enabling also un-pauses a tenant the worker gave up on
        row.last_status = None
    record_audit(db, tenant_id=user.tenant_id, user_id=user.id, action="steward.enabled" if body.enabled else "steward.disabled",
                 request=request, resource_type="steward")  # fmt: skip
    db.commit()
    return _settings_out(db, user.tenant_id)


@router.get("/proposals", response_model=list[ProposalOut])
def list_proposals(
    proposal_status: ProposalStatus | None = Query("pending", alias="status"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require(Permission.PROJECT_READ)),
    db: Session = Depends(get_db),
) -> list[StewardProposal]:
    stmt = select(StewardProposal).where(StewardProposal.tenant_id == user.tenant_id)
    if proposal_status:
        stmt = stmt.where(StewardProposal.status == proposal_status)
    return list(db.scalars(stmt.order_by(StewardProposal.created_at.desc()).limit(limit).offset(offset)))


def _get_proposal(db: Session, user: User, proposal_id: uuid.UUID) -> StewardProposal:
    prop = db.scalar(
        select(StewardProposal)
        .where(StewardProposal.id == proposal_id, StewardProposal.tenant_id == user.tenant_id)
        .execution_options(populate_existing=True)  # re-read: status is changed with core UPDATEs
    )
    if prop is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found")
    return prop


def _finish(db: Session, prop_id: uuid.UUID, user: User, to: str) -> None:
    db.execute(
        StewardProposal.__table__.update()  # type: ignore[attr-defined]
        .where(StewardProposal.id == prop_id, StewardProposal.tenant_id == user.tenant_id)
        .values(status=to)
    )
    db.commit()


@router.post("/proposals/{proposal_id}/approve", response_model=ProposalOut)
def approve(
    proposal_id: uuid.UUID,
    request: Request,
    user: User = Depends(require(Permission.PROJECT_WRITE)),
    db: Session = Depends(get_db),
) -> StewardProposal:
    """A human approves ONE proposal. It runs with the approver's own permissions, not the steward's."""
    prop = _get_proposal(db, user, proposal_id)
    spec = TOOLS.get(prop.tool)
    # The steward can't hold delete rights, but the approval path refuses destructive tools regardless.
    if spec is None or spec.risk is Risk.DESTRUCTIVE:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This proposal cannot be approved")
    if not has_permission(user.role, spec.permission):  # re-check the CURRENT role
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions")
    try:
        parsed = spec.args_model.model_validate(prop.args)
    except ValidationError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid arguments") from None

    # Optimistic concurrency: if anyone changed the project after the proposal was made, don't overwrite them.
    current = db.scalar(
        select(Project.updated_at).where(Project.id == prop.project_id, Project.tenant_id == user.tenant_id)
    )
    if current is None or current != prop.base_updated_at:
        claim_proposal(db, tenant_id=user.tenant_id, proposal_id=prop.id, decider=user.id, to="stale")
        db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, "The project changed after this was proposed")

    if not claim_proposal(db, tenant_id=user.tenant_id, proposal_id=prop.id, decider=user.id, to="approved"):
        raise HTTPException(status.HTTP_409_CONFLICT, "This proposal was already decided")
    record_audit(db, tenant_id=user.tenant_id, user_id=user.id, action="steward.proposal_approved", request=request,
                 resource_type="steward_proposal", resource_id=prop.id, detail={"tool": prop.tool})  # fmt: skip
    try:
        result = spec.fn(ToolContext(db, user, request), parsed)  # tools commit, which also persists the claim
    except Exception as exc:
        log.error("applying proposal %s failed: %s", prop.id, type(exc).__name__)
        db.rollback()
        _finish(db, prop.id, user, "failed")
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "The change could not be applied") from None
    _finish(db, prop.id, user, "failed" if "error" in result else "executed")
    return _get_proposal(db, user, proposal_id)


@router.post("/proposals/{proposal_id}/reject", response_model=ProposalOut)
def reject(
    proposal_id: uuid.UUID,
    request: Request,
    user: User = Depends(require(Permission.PROJECT_WRITE)),
    db: Session = Depends(get_db),
) -> StewardProposal:
    prop = _get_proposal(db, user, proposal_id)
    if not claim_proposal(db, tenant_id=user.tenant_id, proposal_id=prop.id, decider=user.id, to="rejected"):
        raise HTTPException(status.HTTP_409_CONFLICT, "This proposal was already decided")
    record_audit(db, tenant_id=user.tenant_id, user_id=user.id, action="steward.proposal_rejected", request=request,
                 resource_type="steward_proposal", resource_id=prop.id)  # fmt: skip
    db.commit()
    return _get_proposal(db, user, proposal_id)
