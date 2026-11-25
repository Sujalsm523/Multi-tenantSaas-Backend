"""The agent's tools. Each tool is a thin wrapper over the same tenant-scoped database session the
API uses, so a tool can never see or change another tenant's rows (row-level security applies)."""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from fastapi import Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import Project, User
from app.rbac import Permission


class Risk(StrEnum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")  # reject unexpected arguments outright


class ListProjectsArgs(_Args):
    limit: int = Field(20, ge=1, le=50)


class GetProjectArgs(_Args):
    project_id: uuid.UUID


class CreateProjectArgs(_Args):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)


class UpdateProjectArgs(_Args):
    project_id: uuid.UUID
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)


class DeleteProjectArgs(_Args):
    project_id: uuid.UUID


@dataclass
class ToolContext:
    db: Session
    user: User
    request: Request


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    permission: Permission  # the CALLER must hold this: an agent never exceeds its user's rights
    risk: Risk
    args_model: type[BaseModel]
    fn: Callable[[ToolContext, Any], dict[str, Any]]


def _view(p: Project) -> dict[str, Any]:
    return {"id": str(p.id), "name": p.name[:120], "description": (p.description or "")[:500]}


def _find(ctx: ToolContext, project_id: uuid.UUID) -> Project | None:
    return ctx.db.scalar(select(Project).where(Project.id == project_id, Project.tenant_id == ctx.user.tenant_id))


def _audit(ctx: ToolContext, action: str, project_id: uuid.UUID, detail: dict[str, Any] | None = None) -> None:
    record_audit(
        ctx.db, tenant_id=ctx.user.tenant_id, user_id=ctx.user.id, action=action, request=ctx.request,
        resource_type="project", resource_id=project_id, detail={"via": "agent", **(detail or {})},
    )  # fmt: skip


def list_projects(ctx: ToolContext, a: ListProjectsArgs) -> dict[str, Any]:
    stmt = (
        select(Project)
        .where(Project.tenant_id == ctx.user.tenant_id)
        .order_by(Project.created_at.desc())
        .limit(a.limit)
    )
    return {"projects": [_view(p) for p in ctx.db.scalars(stmt)]}


def get_project(ctx: ToolContext, a: GetProjectArgs) -> dict[str, Any]:
    p = _find(ctx, a.project_id)
    return {"project": _view(p)} if p else {"error": "project not found"}


def create_project(ctx: ToolContext, a: CreateProjectArgs) -> dict[str, Any]:
    p = Project(tenant_id=ctx.user.tenant_id, created_by=ctx.user.id, name=a.name, description=a.description)
    ctx.db.add(p)
    ctx.db.flush()
    _audit(ctx, "project.create", p.id)
    ctx.db.commit()
    return {"created": _view(p)}


def update_project(ctx: ToolContext, a: UpdateProjectArgs) -> dict[str, Any]:
    p = _find(ctx, a.project_id)
    if p is None:
        return {"error": "project not found"}
    for field, value in a.model_dump(exclude_unset=True, exclude={"project_id"}).items():
        setattr(p, field, value)
    _audit(ctx, "project.update", p.id)
    ctx.db.commit()
    ctx.db.refresh(p)
    return {"updated": _view(p)}


def delete_project(ctx: ToolContext, a: DeleteProjectArgs) -> dict[str, Any]:
    p = _find(ctx, a.project_id)
    if p is None:
        return {"error": "project not found"}
    ctx.db.delete(p)
    _audit(ctx, "project.delete", a.project_id)
    ctx.db.commit()
    return {"deleted": str(a.project_id)}


TOOLS: dict[str, ToolSpec] = {
    t.name: t
    for t in (
        ToolSpec("list_projects", "List the workspace's projects.", Permission.PROJECT_READ, Risk.READ, ListProjectsArgs, list_projects),
        ToolSpec("get_project", "Get one project by id.", Permission.PROJECT_READ, Risk.READ, GetProjectArgs, get_project),
        ToolSpec("create_project", "Create a project.", Permission.PROJECT_WRITE, Risk.WRITE, CreateProjectArgs, create_project),
        ToolSpec("update_project", "Rename or re-describe a project.", Permission.PROJECT_WRITE, Risk.WRITE, UpdateProjectArgs, update_project),
        ToolSpec("delete_project", "Permanently delete a project.", Permission.PROJECT_DELETE, Risk.DESTRUCTIVE, DeleteProjectArgs, delete_project),
    )
}  # fmt: skip


def tool_schemas() -> list[dict[str, Any]]:
    return [
        {"name": t.name, "description": t.description, "input_schema": t.args_model.model_json_schema()}
        for t in TOOLS.values()
    ]
