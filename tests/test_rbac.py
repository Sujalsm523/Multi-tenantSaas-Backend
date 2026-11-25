import pytest

from tests.conftest import API, auth


@pytest.fixture
def org(make_tenant, add_user):
    owner = make_tenant("acme")
    return {
        "owner": owner,
        "admin": add_user(owner, "admin"),
        "member": add_user(owner, "member"),
        "viewer": add_user(owner, "viewer"),
    }


def test_viewer_is_read_only(client, org, make_project):
    h = org["viewer"]["h"]
    pid = make_project(org["owner"]["h"])["id"]
    assert client.get(f"{API}/projects", headers=h).status_code == 200
    assert client.get(f"{API}/projects/{pid}", headers=h).status_code == 200
    assert client.post(f"{API}/projects", json={"name": "x"}, headers=h).status_code == 403
    assert client.patch(f"{API}/projects/{pid}", json={"name": "x"}, headers=h).status_code == 403
    assert client.delete(f"{API}/projects/{pid}", headers=h).status_code == 403
    assert client.get(f"{API}/audit-logs", headers=h).status_code == 403
    assert (
        client.post(f"{API}/users", json={"email": "a@b.example.com", "password": "x" * 12}, headers=h).status_code
        == 403
    )


def test_member_can_write_but_not_delete_or_administer(client, org):
    h = org["member"]["h"]
    created = client.post(f"{API}/projects", json={"name": "mine"}, headers=h)
    assert created.status_code == 201
    pid = created.json()["id"]
    assert client.patch(f"{API}/projects/{pid}", json={"description": "edited"}, headers=h).status_code == 200
    assert client.delete(f"{API}/projects/{pid}", headers=h).status_code == 403
    assert client.get(f"{API}/audit-logs", headers=h).status_code == 403
    assert (
        client.post(f"{API}/users", json={"email": "a@b.example.com", "password": "x" * 12}, headers=h).status_code
        == 403
    )


def test_admin_can_delete_read_audit_and_manage_lower_roles(client, org, make_project):
    h = org["admin"]["h"]
    pid = make_project(org["member"]["h"])["id"]
    assert client.delete(f"{API}/projects/{pid}", headers=h).status_code == 204
    assert client.get(f"{API}/audit-logs", headers=h).status_code == 200

    new = client.post(
        f"{API}/users", json={"email": "new@acme.example.com", "password": "x" * 12, "role": "member"}, headers=h
    )
    assert new.status_code == 201
    promoted = client.patch(f"{API}/users/{new.json()['id']}", json={"role": "viewer"}, headers=h)
    assert promoted.status_code == 200 and promoted.json()["role"] == "viewer"
    # but admins cannot rename the tenant
    assert client.patch(f"{API}/tenant", json={"name": "Hijacked"}, headers=h).status_code == 403


def test_admin_cannot_escalate_privileges(client, org):
    h = org["admin"]["h"]
    pw = "x" * 12
    # can't create an owner or another admin
    assert (
        client.post(
            f"{API}/users", json={"email": "o@acme.example.com", "password": pw, "role": "owner"}, headers=h
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API}/users", json={"email": "a2@acme.example.com", "password": pw, "role": "admin"}, headers=h
        ).status_code
        == 403
    )
    # can't touch the owner (demote or deactivate)
    owner_id = str(org["owner"]["user_id"])
    assert client.patch(f"{API}/users/{owner_id}", json={"role": "viewer"}, headers=h).status_code == 403
    assert client.patch(f"{API}/users/{owner_id}", json={"is_active": False}, headers=h).status_code == 403
    # can't promote a member to admin/owner
    member_id = org["member"]["id"]
    assert client.patch(f"{API}/users/{member_id}", json={"role": "admin"}, headers=h).status_code == 403
    # can't edit self
    assert client.patch(f"{API}/users/{org['admin']['id']}", json={"role": "owner"}, headers=h).status_code == 403


def test_owner_powers_and_last_owner_protection(client, org):
    h = org["owner"]["h"]
    assert client.patch(f"{API}/tenant", json={"name": "Acme Corp"}, headers=h).json()["name"] == "Acme Corp"
    # owner can promote an admin to a second owner...
    r = client.patch(f"{API}/users/{org['admin']['id']}", json={"role": "owner"}, headers=h)
    assert r.status_code == 200 and r.json()["role"] == "owner"
    # ...but can never modify themselves, so a tenant always keeps at least one owner
    assert client.patch(f"{API}/users/{org['owner']['user_id']}", json={"role": "viewer"}, headers=h).status_code == 403


def test_role_change_and_deactivation_take_effect_immediately(client, org, login):
    owner_h, member = org["owner"]["h"], org["member"]
    assert client.get(f"{API}/audit-logs", headers=member["h"]).status_code == 403

    client.patch(f"{API}/users/{member['id']}", json={"role": "admin"}, headers=owner_h)
    # the old token is revoked (token_version bumped), so stale privileges can't linger
    assert client.get(f"{API}/audit-logs", headers=member["h"]).status_code == 401
    fresh = login("acme", member["email"]).json()
    assert client.get(f"{API}/audit-logs", headers=auth(fresh)).status_code == 200

    client.patch(f"{API}/users/{member['id']}", json={"is_active": False}, headers=owner_h)
    assert client.get(f"{API}/auth/me", headers=auth(fresh)).status_code == 401
    assert login("acme", member["email"]).status_code == 401


def test_duplicate_email_in_same_tenant_conflicts(client, org):
    r = client.post(
        f"{API}/users",
        json={"email": org["member"]["email"], "password": "x" * 12, "role": "viewer"},
        headers=org["owner"]["h"],
    )
    assert r.status_code == 409


def test_rbac_unit_rules():
    from app.rbac import Permission, Role, can_manage, has_permission

    assert not has_permission("nonsense-role", Permission.PROJECT_READ)  # unknown role fails closed
    assert has_permission(Role.OWNER, Permission.TENANT_MANAGE)
    assert not has_permission(Role.ADMIN, Permission.TENANT_MANAGE)
    assert can_manage("admin", "member", "viewer")
    assert not can_manage("admin", "admin")
    assert can_manage("owner", "owner", "viewer")
