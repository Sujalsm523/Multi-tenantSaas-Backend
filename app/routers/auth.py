import uuid

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import Settings, get_settings
from app.db import anonymous_session, set_tenant
from app.deps import get_current_user, get_db
from app.models import Tenant, User
from app.rbac import Role
from app.schemas import LoginRequest, RefreshRequest, RegisterRequest, TokenPair, UserOut
from app.security import burn_password_check, create_token, decode_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

INVALID_LOGIN = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")


def _issue_tokens(user: User, settings: Settings) -> TokenPair:
    return TokenPair(
        access_token=create_token(user, "access"),
        refresh_token=create_token(user, "refresh"),
        expires_in=settings.access_token_minutes * 60,
    )


@router.post("/register", response_model=TokenPair, status_code=status.HTTP_201_CREATED)
def register_tenant(
    body: RegisterRequest,
    request: Request,
    db: Session = Depends(anonymous_session),
    settings: Settings = Depends(get_settings),
) -> TokenPair:
    """Create a new tenant and its first user (the owner)."""
    if not settings.allow_tenant_registration:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Registration is disabled")

    # We generate the tenant id up front and enter that tenant's context, so even the
    # bootstrap inserts pass through row-level security: no privileged bypass needed.
    tenant_id = uuid.uuid4()
    set_tenant(db, tenant_id)
    db.add(Tenant(id=tenant_id, name=body.tenant_name, slug=body.tenant_slug))
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Tenant slug is already taken") from None

    user = User(
        tenant_id=tenant_id,
        email=body.email.lower(),
        password_hash=hash_password(body.password),
        role=Role.OWNER,
    )
    db.add(user)
    db.flush()
    record_audit(
        db,
        tenant_id=tenant_id,
        user_id=user.id,
        action="tenant.register",
        request=request,
        resource_type="tenant",
        resource_id=tenant_id,
    )
    db.commit()
    return _issue_tokens(user, settings)


@router.post("/login", response_model=TokenPair)
def login(
    body: LoginRequest,
    request: Request,
    db: Session = Depends(anonymous_session),
    settings: Settings = Depends(get_settings),
) -> TokenPair:
    # Step 1: resolve slug -> tenant. The tenants policy only exposes the single row whose
    # slug equals `app.lookup_slug`, so this can't be used to enumerate tenants.
    db.info["lookup_slug"] = body.tenant_slug
    tenant = db.scalar(select(Tenant).where(Tenant.slug == body.tenant_slug))
    if tenant is None:
        burn_password_check(body.password)
        raise INVALID_LOGIN

    # Step 2: from here on every query runs inside that tenant's row-level security scope.
    set_tenant(db, tenant.id)
    user = db.scalar(select(User).where(User.tenant_id == tenant.id, User.email == body.email.lower()))

    if user is None or not user.is_active:
        burn_password_check(body.password)
        ok = False
    else:
        ok = verify_password(body.password, user.password_hash)

    if not ok:
        record_audit(
            db,
            tenant_id=tenant.id,
            user_id=user.id if user else None,
            action="auth.login_failed",
            request=request,
            detail={"email": body.email.lower()},
        )
        db.commit()
        raise INVALID_LOGIN

    assert user is not None
    record_audit(db, tenant_id=tenant.id, user_id=user.id, action="auth.login", request=request)
    db.commit()
    return _issue_tokens(user, settings)


@router.post("/refresh", response_model=TokenPair)
def refresh(
    body: RefreshRequest,
    db: Session = Depends(anonymous_session),
    settings: Settings = Depends(get_settings),
) -> TokenPair:
    try:
        claims = decode_token(body.refresh_token, "refresh")
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token") from None

    set_tenant(db, claims.tenant_id)
    user = db.scalar(select(User).where(User.id == claims.user_id, User.tenant_id == claims.tenant_id))
    if user is None or not user.is_active or user.token_version != claims.token_version:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")
    return _issue_tokens(user, settings)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
def logout_all(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    """Revoke every access and refresh token issued to this user so far."""
    user.token_version += 1
    record_audit(db, tenant_id=user.tenant_id, user_id=user.id, action="auth.logout_all", request=request)
    db.commit()
