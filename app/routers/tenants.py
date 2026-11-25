from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.deps import get_current_user, get_db, require
from app.models import Tenant, User
from app.rbac import Permission
from app.schemas import TenantOut, TenantUpdate

router = APIRouter(prefix="/tenant", tags=["tenant"])


@router.get("", response_model=TenantOut)
def get_tenant(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Tenant:
    return db.scalars(select(Tenant).where(Tenant.id == user.tenant_id)).one()


@router.patch("", response_model=TenantOut)
def rename_tenant(
    body: TenantUpdate,
    request: Request,
    user: User = Depends(require(Permission.TENANT_MANAGE)),
    db: Session = Depends(get_db),
) -> Tenant:
    tenant = db.scalars(select(Tenant).where(Tenant.id == user.tenant_id)).one()
    tenant.name = body.name
    record_audit(
        db,
        tenant_id=user.tenant_id,
        user_id=user.id,
        action="tenant.rename",
        request=request,
        resource_type="tenant",
        resource_id=tenant.id,
    )
    db.commit()
    return tenant
