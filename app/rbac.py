"""Role-based access control: roles, permissions and the hierarchy between roles."""

from enum import StrEnum


class Role(StrEnum):
    VIEWER = "viewer"
    MEMBER = "member"
    ADMIN = "admin"
    OWNER = "owner"


class Permission(StrEnum):
    PROJECT_READ = "project:read"
    PROJECT_WRITE = "project:write"
    PROJECT_DELETE = "project:delete"
    USER_READ = "user:read"
    USER_MANAGE = "user:manage"
    AUDIT_READ = "audit:read"
    TENANT_MANAGE = "tenant:manage"
    AGENT_USE = "agent:use"


_VIEWER = {Permission.PROJECT_READ, Permission.USER_READ, Permission.AGENT_USE}
_MEMBER = _VIEWER | {Permission.PROJECT_WRITE}
_ADMIN = _MEMBER | {Permission.PROJECT_DELETE, Permission.USER_MANAGE, Permission.AUDIT_READ}
_OWNER = _ADMIN | {Permission.TENANT_MANAGE}

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset(_VIEWER),
    Role.MEMBER: frozenset(_MEMBER),
    Role.ADMIN: frozenset(_ADMIN),
    Role.OWNER: frozenset(_OWNER),
}

_RANK = {Role.VIEWER: 1, Role.MEMBER: 2, Role.ADMIN: 3, Role.OWNER: 4}


def has_permission(role: str, permission: Permission) -> bool:
    try:
        return permission in ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return False  # unknown role string -> no permissions (fail closed)


def can_manage(actor_role: str, target_role: str, new_role: str | None = None) -> bool:
    """Privilege-escalation guard for user management.

    Owners can manage anyone. Everyone else may only touch users who rank strictly
    below them, and may only hand out roles strictly below their own. So an admin
    can never create or promote an owner, or modify another admin.
    """
    actor = Role(actor_role)
    if actor is Role.OWNER:
        return True
    if _RANK[Role(target_role)] >= _RANK[actor]:
        return False
    if new_role is not None and _RANK[Role(new_role)] >= _RANK[actor]:
        return False
    return True
