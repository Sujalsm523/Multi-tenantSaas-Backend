"""Human-in-the-loop confirmation tokens.

When the policy requires confirmation, the agent does NOT run the action. It returns a short-lived
signed token that binds the exact tool, arguments, user and tenant. Only a separate request from the
human (POST /agent/confirm) can redeem it, so the model can't confirm its own actions or swap arguments.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from app.config import get_settings
from app.models import User

CONFIRM_TTL = timedelta(minutes=5)


def create_confirmation(user: User, tool: str, args: dict[str, Any]) -> tuple[str, str]:
    s = get_settings()
    now = datetime.now(UTC)
    jti = uuid.uuid4().hex
    token = jwt.encode(
        {
            "iss": s.jwt_issuer, "aud": s.jwt_audience, "typ": "confirm",
            "sub": str(user.id), "tid": str(user.tenant_id),
            "tool": tool, "args": args, "iat": now, "exp": now + CONFIRM_TTL, "jti": jti,
        },
        s.jwt_secret,
        algorithm="HS256",
    )  # fmt: skip
    return token, jti


def verify_confirmation(token: str, user: User) -> tuple[str, dict[str, Any], str]:
    """Return (tool, args, jti). Raises jwt.PyJWTError unless valid AND issued to this same user."""
    s = get_settings()
    p = jwt.decode(
        token, s.jwt_secret, algorithms=["HS256"], issuer=s.jwt_issuer, audience=s.jwt_audience,
        options={"require": ["exp", "iat", "sub", "tid", "typ", "tool", "args", "jti"]},
    )  # fmt: skip
    if p["typ"] != "confirm" or p["sub"] != str(user.id) or p["tid"] != str(user.tenant_id):
        raise jwt.InvalidTokenError("confirmation token was not issued to this user")
    return p["tool"], p["args"], p["jti"]
