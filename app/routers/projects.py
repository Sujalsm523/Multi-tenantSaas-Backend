import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.deps import get_db, require
from app.models import Project, User
from app.rbac import Permission
from app.schemas import ProjectCreate, ProjectOut, ProjectUpdate

router = APIRouter(prefix="/projects", tags=["projects"])


def _get_project_or_404(db: Session, tenant_id: uuid.UUID, project_id: uuid.UUID) -> Project:
    # Another tenant's project is indistinguishable from a missing one: always 404, never 403.
    project = db.scalar(select(Project).where(Project.id == project_id, Project.tenant_id == tenant_id))
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return project


@router.get("", response_model=list[ProjectOut])
def list_projects(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require(Permission.PROJECT_READ)),
    db: Session = Depends(get_db),
) -> list[Project]:
    stmt = (
        select(Project)
        .where(Project.tenant_id == user.tenant_id)
        .order_by(Project.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt))


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    body: ProjectCreate,
    request: Request,
    user: User = Depends(require(Permission.PROJECT_WRITE)),
    db: Session = Depends(get_db),
) -> Project:
    project = Project(tenant_id=user.tenant_id, created_by=user.id, name=body.name, description=body.description)
    db.add(project)
    db.flush()
    record_audit(
        db,
        tenant_id=user.tenant_id,
        user_id=user.id,
        action="project.create",
        request=request,
        resource_type="project",
        resource_id=project.id,
    )
    db.commit()
    return project


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: uuid.UUID,
    user: User = Depends(require(Permission.PROJECT_READ)),
    db: Session = Depends(get_db),
) -> Project:
    return _get_project_or_404(db, user.tenant_id, project_id)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: uuid.UUID,
    body: ProjectUpdate,
    request: Request,
    user: User = Depends(require(Permission.PROJECT_WRITE)),
    db: Session = Depends(get_db),
) -> Project:
    project = _get_project_or_404(db, user.tenant_id, project_id)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(project, field, value)
    record_audit(
        db,
        tenant_id=user.tenant_id,
        user_id=user.id,
        action="project.update",
        request=request,
        resource_type="project",
        resource_id=project.id,
    )
    db.commit()
    db.refresh(project)
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: uuid.UUID,
    request: Request,
    user: User = Depends(require(Permission.PROJECT_DELETE)),
    db: Session = Depends(get_db),
) -> Response:
    project = _get_project_or_404(db, user.tenant_id, project_id)
    db.delete(project)
    record_audit(
        db,
        tenant_id=user.tenant_id,
        user_id=user.id,
        action="project.delete",
        request=request,
        resource_type="project",
        resource_id=project_id,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
