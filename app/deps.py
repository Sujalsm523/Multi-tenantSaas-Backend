from collections.abc import Callable, Iterator

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import new_session
from app.models import User
from app.rbac import Permission, has_permission
from app.security import TokenClaims, decode_token

bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_claims(creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> TokenClaims:
    if creds is None:
        raise _unauthorized()
    try:
        return decode_token(creds.credentials, "access")
    except jwt.PyJWTError:
        raise _unauthorized() from None


def get_db(claims: TokenClaims = Depends(get_claims)) -> Iterator[Session]:
    """Session bound to the tenant named in the verified token."""
    db = new_session(claims.tenant_id)
    try:
        yield db
    finally:
        db.close()


def get_current_user(claims: TokenClaims = Depends(get_claims), db: Session = Depends(get_db)) -> User:
    """Load the caller from the database on every request.

    The role is read from the DB (not trusted from the token), so role changes and
    deactivation take effect immediately. `token_version` lets us revoke old tokens.
    """
    user = db.scalar(select(User).where(User.id == claims.user_id, User.tenant_id == claims.tenant_id))
    if user is None or not user.is_active or user.token_version != claims.token_version:
        raise _unauthorized()
    return user


def require(permission: Permission) -> Callable[..., User]:
    def checker(user: User = Depends(get_current_user)) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions")
        return user

    return checker
