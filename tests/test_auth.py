from datetime import UTC, datetime, timedelta

import jwt

from tests.conftest import API, JWT_SECRET, PASSWORD, auth


def _forge(claims_from: dict, secret: str, algorithm: str = "HS256", **overrides) -> str:
    """Build a token shaped like ours, to test that the server rejects bad ones."""
    now = datetime.now(UTC)
    payload = {
        "iss": "multitenant-saas",
        "aud": "multitenant-saas-api",
        "sub": str(claims_from["user_id"]),
        "tid": str(claims_from["tenant_id"]),
        "tv": 0,
        "typ": "access",
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    payload.update(overrides)
    return jwt.encode(payload, secret or None, algorithm=algorithm)


def test_register_login_and_me(client, make_tenant, login):
    t = make_tenant("acme")
    me = client.get(f"{API}/auth/me", headers=t["h"])
    assert me.status_code == 200
    assert me.json()["role"] == "owner" and me.json()["email"] == "owner@acme.example.com"

    r = login("acme", "owner@acme.example.com")
    assert r.status_code == 200
    assert client.get(f"{API}/auth/me", headers=auth(r.json())).status_code == 200


def test_duplicate_slug_is_rejected(client, make_tenant):
    make_tenant("acme")
    r = client.post(
        f"{API}/auth/register",
        json={"tenant_name": "Other", "tenant_slug": "acme", "email": "x@y.example.com", "password": PASSWORD},
    )
    assert r.status_code == 409


def test_weak_password_and_bad_slug_rejected(client):
    base = {"tenant_name": "Acme", "tenant_slug": "acme", "email": "a@b.example.com", "password": PASSWORD}
    assert client.post(f"{API}/auth/register", json={**base, "password": "short"}).status_code == 422
    assert client.post(f"{API}/auth/register", json={**base, "tenant_slug": "Bad Slug!"}).status_code == 422


def test_same_email_can_exist_in_two_tenants(client, make_tenant, login):
    make_tenant("acme", "ceo@shared.example.com")
    make_tenant("globex", "ceo@shared.example.com")
    assert login("acme", "ceo@shared.example.com").status_code == 200
    assert login("globex", "ceo@shared.example.com").status_code == 200


def test_login_failures_are_indistinguishable(client, make_tenant, login):
    make_tenant("acme")
    wrong_pw = login("acme", "owner@acme.example.com", "not-the-password")
    no_user = login("acme", "ghost@acme.example.com")
    no_tenant = login("nope", "owner@acme.example.com")
    assert {r.status_code for r in (wrong_pw, no_user, no_tenant)} == {401}
    assert wrong_pw.json() == no_user.json() == no_tenant.json()


def test_user_cannot_log_into_another_tenant(client, make_tenant, login):
    make_tenant("acme")
    make_tenant("globex")
    assert login("globex", "owner@acme.example.com").status_code == 401


def test_login_does_not_let_you_enumerate_tenants(client, make_tenant):
    """Without the exact slug there is no way to see a tenant row through the login lookup."""
    from sqlalchemy import text

    from app.db import new_session

    make_tenant("acme")
    make_tenant("globex")
    db = new_session()
    try:
        db.info["lookup_slug"] = "acme"
        names = [r[0] for r in db.execute(text("SELECT slug FROM tenants"))]
    finally:
        db.close()
    assert names == ["acme"]


def test_refresh_flow_and_token_type_confusion(client, make_tenant):
    t = make_tenant("acme")
    access, refresh = t["tokens"]["access_token"], t["tokens"]["refresh_token"]

    # refresh token is not usable as an access token, and vice versa
    assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {refresh}"}).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": access}).status_code == 401

    r = client.post(f"{API}/auth/refresh", json={"refresh_token": refresh})
    assert r.status_code == 200
    assert client.get(f"{API}/auth/me", headers=auth(r.json())).status_code == 200


def test_missing_and_garbage_tokens(client):
    assert client.get(f"{API}/projects").status_code == 401
    assert client.get(f"{API}/projects", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_forged_expired_and_alg_none_tokens_rejected(client, make_tenant):
    t = make_tenant("acme")
    ids = {"user_id": t["user_id"], "tenant_id": t["tenant_id"]}
    secret = JWT_SECRET

    good = _forge(ids, secret)
    assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {good}"}).status_code == 200

    expired = _forge(ids, secret, exp=datetime.now(UTC) - timedelta(minutes=1))
    wrong_key = _forge(ids, "x" * 40)
    alg_none = _forge(ids, "", algorithm="none")
    wrong_aud = _forge(ids, secret, aud="someone-else")
    for bad in (expired, wrong_key, alg_none, wrong_aud):
        assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {bad}"}).status_code == 401


def test_logout_all_revokes_existing_tokens(client, make_tenant, login):
    t = make_tenant("acme")
    assert client.post(f"{API}/auth/logout-all", headers=t["h"]).status_code == 204
    assert client.get(f"{API}/auth/me", headers=t["h"]).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": t["tokens"]["refresh_token"]}).status_code == 401
    # a fresh login works
    fresh = login("acme", "owner@acme.example.com")
    assert client.get(f"{API}/auth/me", headers=auth(fresh.json())).status_code == 200


def test_login_attempts_are_audited(client, make_tenant, login):
    t = make_tenant("acme")
    login("acme", "owner@acme.example.com", "wrong-password-here")
    logs = client.get(f"{API}/audit-logs", headers=t["h"]).json()
    assert "auth.login_failed" in {entry["action"] for entry in logs}
