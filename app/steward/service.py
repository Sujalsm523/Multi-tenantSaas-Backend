"""Shared pieces of the steward: its service identity, proposal bookkeeping and approval."""

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.models import Project, StewardProposal, StewardSettings, User

STEWARD_EMAIL = "steward@steward.invalid"
# Not a valid Argon2 hash, so verify_password() is always False: nobody can ever log in as the steward.
_NO_PASSWORD = "!steward-has-no-password"


@dataclass
class NoRequest:
    """Stands in for the HTTP request the tools and audit helper expect. The worker has none."""

    client = None


def ensure_settings(db: Session, tenant_id: uuid.UUID) -> StewardSettings:
    row = db.get(StewardSettings, tenant_id)
    if row is None:
        row = StewardSettings(tenant_id=tenant_id, enabled=False, consecutive_failures=0)
        db.add(row)
        db.flush()
    return row


def ensure_service_user(db: Session, tenant_id: uuid.UUID) -> User:
    """The steward acts as an inactive MEMBER of the tenant. A member can read and edit projects but
    cannot delete them, so the agent's permission policy rejects any delete before it is even confirmed."""
    user = db.scalar(select(User).where(User.tenant_id == tenant_id, User.email == STEWARD_EMAIL))
    if user is None:
        user = User(
            tenant_id=tenant_id, email=STEWARD_EMAIL, password_hash=_NO_PASSWORD, role="member", is_active=False
        )
        db.add(user)
        db.flush()
    return user


def idempotency_key(tool: str, args: dict[str, Any]) -> str:
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def store_proposal(db: Session, *, tenant_id: uuid.UUID, tool: str, args: dict[str, Any]) -> bool:
    """Insert a proposal unless an identical one already exists (pending, rejected or done).
    Returns True if a new row was stored. Safe under retries and concurrent workers."""
    try:
        project_id = uuid.UUID(str(args["project_id"]))
    except (KeyError, ValueError):
        return False
    base = db.scalar(select(Project.updated_at).where(Project.id == project_id, Project.tenant_id == tenant_id))
    if base is None:
        return False  # the project does not exist (or is not ours): nothing to propose
    stmt = (
        pg_insert(StewardProposal)
        .values(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            project_id=project_id,
            tool=tool,
            args=args,
            idempotency_key=idempotency_key(tool, args),
            base_updated_at=base,
            status="pending",
        )  # fmt: skip
        .on_conflict_do_nothing(constraint="uq_proposal_idempotency")
        .returning(StewardProposal.id)
    )
    return db.execute(stmt).first() is not None  # no row back means an identical proposal already exists


def claim_proposal(db: Session, *, tenant_id: uuid.UUID, proposal_id: uuid.UUID, decider: uuid.UUID, to: str) -> bool:
    """Atomically move a proposal out of 'pending'. Only one caller can win, so it can't be applied twice."""
    res = db.execute(
        update(StewardProposal)
        .where(
            StewardProposal.id == proposal_id,
            StewardProposal.tenant_id == tenant_id,
            StewardProposal.status == "pending",
        )
        .values(status=to, decided_by=decider, decided_at=datetime.now(UTC))
    )
    return res.rowcount == 1
