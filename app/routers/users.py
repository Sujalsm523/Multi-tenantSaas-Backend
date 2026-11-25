import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.deps import get_db, require
from app.models import User
from app.rbac import Permission, can_manage
from app.schemas import UserCreate, UserOut, UserUpdate
from app.security import hash_password

router = APIRouter(prefix="/users", tags=["users"])


def _get_user_or_404(db: Session, tenant_id: uuid.UUID, user_id: uuid.UUID) -> User:
    user = db.scalar(select(User).where(User.id == user_id, User.tenant_id == tenant_id))
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    return user


@router.get("", response_model=list[UserOut])
def list_users(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    actor: User = Depends(require(Permission.USER_READ)),
    db: Session = Depends(get_db),
) -> list[User]:
    stmt = select(User).where(User.tenant_id == actor.tenant_id).order_by(User.created_at).limit(limit).offset(offset)
    return list(db.scalars(stmt))


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    request: Request,
    actor: User = Depends(require(Permission.USER_MANAGE)),
    db: Session = Depends(get_db),
) -> User:
    if not can_manage(actor.role, target_role="viewer", new_role=body.role):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot assign a role at or above your own")
    user = User(
        tenant_id=actor.tenant_id,
        email=body.email.lower(),
        password_hash=hash_password(body.password),
        role=body.role,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A user with this email already exists") from None
    record_audit(
        db,
        tenant_id=actor.tenant_id,
        user_id=actor.id,
        action="user.create",
        request=request,
        resource_type="user",
        resource_id=user.id,
        detail={"role": body.role.value},
    )
    db.commit()
    return user


@router.get("/{user_id}", response_model=UserOut)
def get_user(
    user_id: uuid.UUID,
    actor: User = Depends(require(Permission.USER_READ)),
    db: Session = Depends(get_db),
) -> User:
    return _get_user_or_404(db, actor.tenant_id, user_id)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    request: Request,
    actor: User = Depends(require(Permission.USER_MANAGE)),
    db: Session = Depends(get_db),
) -> User:
    target = _get_user_or_404(db, actor.tenant_id, user_id)
    if target.id == actor.id:
        # Also guarantees a tenant can never lose its last owner by self-demotion.
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot modify your own role or status")
    new_role = body.role.value if body.role else None
    if not can_manage(actor.role, target.role, new_role):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient privileges over this user")

    changes: dict[str, object] = {}
    if new_role is not None and new_role != target.role:
        changes["role"] = {"from": target.role, "to": new_role}
        target.role = new_role
    if body.is_active is not None and body.is_active != target.is_active:
        changes["is_active"] = body.is_active
        target.is_active = body.is_active
    if changes:
        target.token_version += 1  # revoke their existing tokens
        record_audit(
            db,
            tenant_id=actor.tenant_id,
            user_id=actor.id,
            action="user.update",
            request=request,
            resource_type="user",
            resource_id=target.id,
            detail=changes,
        )
    db.commit()
    return target
