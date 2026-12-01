from fastapi import FastAPI
from sqlalchemy import text

from app.config import get_settings
from app.db import get_engine
from app.routers import agent, audit, auth, projects, steward, tenants, users


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Multi-Tenant SaaS Backend",
        version="1.0.0",
        # Don't advertise the API surface in production.
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )

    for router in (
        auth.router,
        tenants.router,
        users.router,
        projects.router,
        audit.router,
        agent.router,
        steward.router,
    ):
        app.include_router(router, prefix="/api/v1")

    @app.get("/health", tags=["ops"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready", tags=["ops"])
    def ready() -> dict[str, str]:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"status": "ready"}

    return app


app = create_app()
