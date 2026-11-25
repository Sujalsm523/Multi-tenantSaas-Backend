"""Database engine, sessions and per-transaction tenant context.

Tenant isolation has three independent layers:
  1. The tenant id comes ONLY from the verified JWT (never from the request body/path/headers).
  2. Every query also filters on tenant_id explicitly.
  3. PostgreSQL Row-Level Security: policies compare each row's tenant_id with the
     `app.current_tenant` setting, which this module sets with `set_config(..., is_local=true)`.

`is_local=true` scopes the setting to the current transaction, so it can never leak to the
next request that reuses the same pooled connection. If no tenant is set, the policies
evaluate to NULL and the query returns zero rows (fail closed).
"""

import uuid
from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Connection, Engine, create_engine, event, text
from sqlalchemy.orm import Session, SessionTransaction, sessionmaker

from app.config import get_settings

_SET_TENANT = text("SELECT set_config('app.current_tenant', :v, true)")
_SET_LOOKUP = text("SELECT set_config('app.lookup_slug', :v, true)")


@lru_cache
def get_engine() -> Engine:
    return create_engine(get_settings().database_url, pool_pre_ping=True, pool_size=10, max_overflow=20)


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


@event.listens_for(Session, "after_begin")
def _apply_context(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    """Re-apply the tenant context at the start of EVERY transaction on this session."""
    tenant_id = session.info.get("tenant_id")
    if tenant_id is not None:
        connection.execute(_SET_TENANT, {"v": str(tenant_id)})
    lookup_slug = session.info.get("lookup_slug")
    if lookup_slug is not None:
        connection.execute(_SET_LOOKUP, {"v": lookup_slug})


def set_tenant(db: Session, tenant_id: uuid.UUID) -> None:
    """Switch an already-open session into a tenant (used by register/login/refresh)."""
    db.info["tenant_id"] = tenant_id
    db.execute(_SET_TENANT, {"v": str(tenant_id)})


def new_session(tenant_id: uuid.UUID | None = None) -> Session:
    db = get_sessionmaker()()
    if tenant_id is not None:
        db.info["tenant_id"] = tenant_id
    return db


def anonymous_session() -> Iterator[Session]:
    """Session with no tenant context, for register / login / refresh."""
    db = new_session()
    try:
        yield db
    finally:
        db.close()  # un-committed work is rolled back
