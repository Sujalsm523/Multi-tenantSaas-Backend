import os
import uuid
from pathlib import Path

# Must be set before the app is imported. CI overrides these via real environment variables.
os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://saas_app:saas_app_pw@localhost:5432/saas_test")
os.environ.setdefault("MIGRATION_DATABASE_URL", "postgresql+psycopg://postgres:postgres@localhost:5432/saas_test")
os.environ.setdefault("APP_DB_PASSWORD", "saas_app_pw")
os.environ.setdefault("JWT_SECRET", "test-only-secret-0123456789-0123456789-abcdef")
os.environ.setdefault("ENVIRONMENT", "test")

import pytest  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402

from alembic import command  # noqa: E402

JWT_SECRET = os.environ["JWT_SECRET"]
ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "correct-horse-battery"
API = "/api/v1"


def _ensure_database() -> None:
    url = make_url(os.environ["MIGRATION_DATABASE_URL"])
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        exists = conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": url.database}).scalar()
        if not exists:
            conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    admin.dispose()


@pytest.fixture(scope="session", autouse=True)
def migrated_database():
    """Build the schema from scratch with the real migrations on every test run."""
    _ensure_database()
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield


@pytest.fixture(scope="session")
def admin_engine(migrated_database):
    """Owner/superuser connection. Bypasses RLS, so tests use it only for setup and for
    checking database-level constraints."""
    engine = create_engine(os.environ["MIGRATION_DATABASE_URL"])
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def clean_tables(admin_engine):
    with admin_engine.begin() as conn:
        conn.execute(text("TRUNCATE tenants CASCADE"))


@pytest.fixture(scope="session")
def client(migrated_database):
    from app.main import app

    with TestClient(app) as c:
        yield c


def auth(tokens: dict) -> dict:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


@pytest.fixture
def login(client):
    def _login(slug: str, email: str, password: str = PASSWORD):
        return client.post(f"{API}/auth/login", json={"tenant_slug": slug, "email": email, "password": password})

    return _login


@pytest.fixture
def make_tenant(client):
    """Register a tenant. Returns slug, ids, tokens and ready-to-use auth headers for its owner."""

    def _make(slug: str, email: str | None = None) -> dict:
        email = email or f"owner@{slug}.example.com"
        r = client.post(
            f"{API}/auth/register",
            json={"tenant_name": slug.title(), "tenant_slug": slug, "email": email, "password": PASSWORD},
        )
        assert r.status_code == 201, r.text
        tokens = r.json()
        h = auth(tokens)
        tenant_id = uuid.UUID(client.get(f"{API}/tenant", headers=h).json()["id"])
        user_id = uuid.UUID(client.get(f"{API}/auth/me", headers=h).json()["id"])
        return {"slug": slug, "email": email, "tokens": tokens, "h": h, "tenant_id": tenant_id, "user_id": user_id}

    return _make


@pytest.fixture
def add_user(client, login):
    """Have `tenant`'s owner create a user with `role`; returns that user's headers and id."""

    def _add(tenant: dict, role: str, email: str | None = None) -> dict:
        email = email or f"{role}@{tenant['slug']}.example.com"
        r = client.post(f"{API}/users", json={"email": email, "password": PASSWORD, "role": role}, headers=tenant["h"])
        assert r.status_code == 201, r.text
        tokens = login(tenant["slug"], email).json()
        return {"email": email, "id": r.json()["id"], "tokens": tokens, "h": auth(tokens)}

    return _add


@pytest.fixture
def make_project(client):
    def _make(headers: dict, name: str = "Roadmap") -> dict:
        r = client.post(f"{API}/projects", json={"name": name}, headers=headers)
        assert r.status_code == 201, r.text
        return r.json()

    return _make


class ScriptedLLM:
    """Returns pre-programmed responses and records what it was shown. For testing policy paths."""

    def __init__(self, *responses):
        from app.agent.llm import LLMResponse

        self.responses = list(responses)
        self.seen: list[list[dict]] = []
        self._default = LLMResponse(text="done")

    def generate(self, *, system, messages, tools):
        self.seen.append([dict(m) for m in messages])
        return self.responses.pop(0) if self.responses else self._default


@pytest.fixture
def override():
    """override(get_llm, my_llm) / override(get_guardrail_config, cfg) for the duration of one test."""
    from app.main import app

    def _set(dependency, value):
        app.dependency_overrides[dependency] = lambda: value

    yield _set
    app.dependency_overrides.clear()
