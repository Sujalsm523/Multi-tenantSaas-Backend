"""The core guarantee: one tenant can never read or change another tenant's data.

Layer 1+2 (token-derived tenant + explicit filters) are tested through the HTTP API.
Layer 3 (PostgreSQL row-level security) is tested by talking to the database directly,
deliberately WITHOUT any tenant filter, as if the application code had a bug.
"""

import uuid

import jwt
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.db import new_session
from tests.conftest import API, JWT_SECRET


@pytest.fixture
def two_tenants(make_tenant, make_project):
    a, b = make_tenant("alpha"), make_tenant("bravo")
    a["project"] = make_project(a["h"], "alpha-secret-plan")
    b["project"] = make_project(b["h"], "bravo-secret-plan")
    return a, b


# --------------------------- layers 1 + 2: HTTP API ---------------------------------------
def test_list_only_returns_own_projects(client, two_tenants):
    a, b = two_tenants
    names_a = [p["name"] for p in client.get(f"{API}/projects", headers=a["h"]).json()]
    names_b = [p["name"] for p in client.get(f"{API}/projects", headers=b["h"]).json()]
    assert names_a == ["alpha-secret-plan"]
    assert names_b == ["bravo-secret-plan"]


def test_cannot_read_update_or_delete_other_tenants_project(client, two_tenants):
    a, b = two_tenants
    pid = a["project"]["id"]

    assert client.get(f"{API}/projects/{pid}", headers=b["h"]).status_code == 404
    assert client.patch(f"{API}/projects/{pid}", json={"name": "pwned"}, headers=b["h"]).status_code == 404
    assert client.delete(f"{API}/projects/{pid}", headers=b["h"]).status_code == 404

    # A's project is untouched. 404 (not 403) so existence isn't leaked either.
    still = client.get(f"{API}/projects/{pid}", headers=a["h"]).json()
    assert still["name"] == "alpha-secret-plan"


def test_cannot_see_or_modify_other_tenants_users(client, two_tenants):
    a, b = two_tenants
    a_owner = str(a["user_id"])
    emails_b = {u["email"] for u in client.get(f"{API}/users", headers=b["h"]).json()}
    assert emails_b == {"owner@bravo.example.com"}
    assert client.get(f"{API}/users/{a_owner}", headers=b["h"]).status_code == 404
    assert client.patch(f"{API}/users/{a_owner}", json={"is_active": False}, headers=b["h"]).status_code == 404
    assert client.get(f"{API}/auth/me", headers=a["h"]).status_code == 200  # A's owner still active


def test_audit_logs_are_tenant_scoped(client, two_tenants):
    a, b = two_tenants
    logs_a = client.get(f"{API}/audit-logs", headers=a["h"]).json()
    logs_b = client.get(f"{API}/audit-logs", headers=b["h"]).json()
    ids_a = {entry["resource_id"] for entry in logs_a}
    ids_b = {entry["resource_id"] for entry in logs_b}
    assert a["project"]["id"] in ids_a and a["project"]["id"] not in ids_b
    assert b["project"]["id"] in ids_b and b["project"]["id"] not in ids_a


def test_client_supplied_tenant_hints_are_ignored(client, two_tenants):
    a, b = two_tenants
    r = client.post(
        f"{API}/projects?tenant_id={b['tenant_id']}",
        json={"name": "spoofed", "tenant_id": str(b["tenant_id"])},
        headers={**a["h"], "X-Tenant-ID": str(b["tenant_id"])},
    )
    assert r.status_code == 201
    created = r.json()["id"]
    assert client.get(f"{API}/projects/{created}", headers=a["h"]).status_code == 200
    assert client.get(f"{API}/projects/{created}", headers=b["h"]).status_code == 404


def test_token_claiming_another_tenant_is_useless(client, two_tenants):
    """Even a correctly signed token that mixes A's user with B's tenant gets nowhere."""
    from datetime import UTC, datetime, timedelta

    a, b = two_tenants
    now = datetime.now(UTC)
    mixed = jwt.encode(
        {
            "iss": "multitenant-saas",
            "aud": "multitenant-saas-api",
            "sub": str(a["user_id"]),
            "tid": str(b["tenant_id"]),
            "tv": 0,
            "typ": "access",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
        JWT_SECRET,
        algorithm="HS256",
    )
    r = client.get(f"{API}/projects", headers={"Authorization": f"Bearer {mixed}"})
    assert r.status_code == 401


# --------------------------- layer 3: PostgreSQL row-level security ------------------------
def _rows(tenant_id, sql, **params):
    db = new_session(tenant_id)
    try:
        return db.execute(text(sql), params).all()
    finally:
        db.close()


def test_rls_filters_rows_even_without_a_where_clause(two_tenants):
    a, b = two_tenants
    projects = _rows(a["tenant_id"], "SELECT name, tenant_id FROM projects")  # no WHERE on purpose
    assert [(p.name, p.tenant_id) for p in projects] == [("alpha-secret-plan", a["tenant_id"])]
    assert len(_rows(a["tenant_id"], "SELECT 1 FROM users")) == 1
    assert {r.tenant_id for r in _rows(b["tenant_id"], "SELECT tenant_id FROM audit_logs")} == {b["tenant_id"]}
    assert [r.id for r in _rows(b["tenant_id"], "SELECT id FROM tenants")] == [b["tenant_id"]]


def test_rls_fails_closed_with_no_tenant_context(two_tenants):
    for table in ("tenants", "users", "projects", "audit_logs"):
        assert _rows(None, f"SELECT 1 FROM {table}") == [], table


def test_rls_context_does_not_leak_across_pooled_connections(two_tenants):
    a, _ = two_tenants
    for _ in range(10):
        assert len(_rows(a["tenant_id"], "SELECT 1 FROM projects")) == 1
        assert _rows(None, "SELECT 1 FROM projects") == []  # next checkout of the pool sees nothing


def test_rls_blocks_cross_tenant_insert(two_tenants):
    a, b = two_tenants
    db = new_session(a["tenant_id"])
    try:
        with pytest.raises(DBAPIError, match="row-level security"):
            db.execute(
                text("INSERT INTO projects (tenant_id, name, created_by) VALUES (:t, 'x', :u)"),
                {"t": b["tenant_id"], "u": b["user_id"]},  # valid FK pair, so only RLS can stop it
            )
    finally:
        db.close()


def test_rls_makes_cross_tenant_update_and_delete_no_ops(client, two_tenants):
    a, b = two_tenants
    db = new_session(a["tenant_id"])
    try:
        upd = db.execute(text("UPDATE projects SET name = 'pwned' WHERE id = :i"), {"i": b["project"]["id"]})
        dele = db.execute(text("DELETE FROM projects WHERE id = :i"), {"i": b["project"]["id"]})
        db.commit()
        assert upd.rowcount == 0 and dele.rowcount == 0
    finally:
        db.close()
    assert client.get(f"{API}/projects/{b['project']['id']}", headers=b["h"]).json()["name"] == "bravo-secret-plan"


def test_api_database_role_is_unprivileged():
    row = _rows(None, "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")[0]
    assert (row.rolsuper, row.rolbypassrls) == (False, False)  # otherwise RLS would be silently skipped


def test_audit_log_is_append_only(two_tenants):
    a, _ = two_tenants
    for sql in ("UPDATE audit_logs SET action = 'tampered'", "DELETE FROM audit_logs"):
        db = new_session(a["tenant_id"])
        try:
            with pytest.raises(DBAPIError, match="permission denied"):
                db.execute(text(sql))
        finally:
            db.close()


def test_database_rejects_cross_tenant_references(admin_engine, two_tenants):
    """Composite FKs: a project can't point at a creator from a different tenant, even for a superuser."""
    a, b = two_tenants
    with pytest.raises(IntegrityError):
        with admin_engine.begin() as conn:
            conn.execute(
                text("INSERT INTO projects (id, tenant_id, name, created_by) VALUES (:i, :t, 'x', :u)"),
                {"i": uuid.uuid4(), "t": b["tenant_id"], "u": a["user_id"]},
            )
