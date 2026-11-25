import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.config import get_settings
from app.models import User

TokenType = Literal["access", "refresh"]

_hasher = PasswordHasher()  # Argon2id with library defaults
_DUMMY_HASH = _hasher.hash("timing-equalisation-dummy")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def burn_password_check(password: str) -> None:
    """Do equivalent work when the account doesn't exist, so response time doesn't reveal it."""
    verify_password(password, _DUMMY_HASH)


@dataclass(frozen=True)
class TokenClaims:
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    token_version: int
    token_type: TokenType


def create_token(user: User, token_type: TokenType) -> str:
    s = get_settings()
    now = datetime.now(UTC)
    lifetime = (
        timedelta(minutes=s.access_token_minutes) if token_type == "access" else timedelta(days=s.refresh_token_days)
    )
    payload = {
        "iss": s.jwt_issuer,
        "aud": s.jwt_audience,
        "sub": str(user.id),
        "tid": str(user.tenant_id),  # the ONLY source of tenant context for a request
        "tv": user.token_version,
        "typ": token_type,
        "iat": now,
        "exp": now + lifetime,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, s.jwt_secret, algorithm="HS256")


def decode_token(token: str, expected_type: TokenType) -> TokenClaims:
    """Verify signature, expiry, issuer, audience and type. Raises jwt.PyJWTError on any problem."""
    s = get_settings()
    payload = jwt.decode(
        token,
        s.jwt_secret,
        algorithms=["HS256"],  # pinned: rejects alg=none and algorithm-confusion attacks
        issuer=s.jwt_issuer,
        audience=s.jwt_audience,
        options={"require": ["exp", "iat", "sub", "tid", "tv", "typ"]},
    )
    if payload["typ"] != expected_type:
        raise jwt.InvalidTokenError("wrong token type")
    try:
        return TokenClaims(
            user_id=uuid.UUID(payload["sub"]),
            tenant_id=uuid.UUID(payload["tid"]),
            token_version=int(payload["tv"]),
            token_type=expected_type,
        )
    except (ValueError, TypeError) as exc:
        raise jwt.InvalidTokenError("malformed claims") from exc
