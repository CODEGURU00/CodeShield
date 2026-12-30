"""Organizations, membership roles, invitations, audit logs and tenant isolation."""

from __future__ import annotations

from conftest import STRONG_PASSWORD, create_org, new_workspace, register_account


def _invite_and_accept(owner, make_client, *, email: str, role: str) -> tuple:
    invitation = owner.client.post(
        "/api/v1/organizations/current/invitations",
        json={"email": email, "role": role},
        headers=owner.headers,
    )
    assert invitation.status_code == 201, invitation.text
    token = invitation.json()["data"]["token"]
    invited = register_account(make_client(), email, full_name=f"{role.title()} Member")
    accepted = invited.client.post("/api/v1/invitations/accept", json={"token": token}, headers=invited.auth)
    assert accepted.status_code == 200, accepted.text
    invited.org_id = owner.org_id
    return invited, invitation.json()["data"]


def test_create_list_and_update_organization(workspace):
    current = workspace.client.get("/api/v1/organizations/current", headers=workspace.headers)
    assert current.status_code == 200
    body = current.json()["data"]
    assert body["name"] == "Acme Security"
    assert body["slug"] == "acme-security"
    assert body["role"] == "owner"
    assert body["member_count"] == 1

    listed = workspace.client.get("/api/v1/organizations", headers=workspace.auth)
    assert listed.status_code == 200
    assert [org["id"] for org in listed.json()["data"]] == [workspace.org_id]

    # A second org with the same name gets a unique slug.
    second = workspace.client.post("/api/v1/organizations", json={"name": "Acme Security"}, headers=workspace.auth)
    assert second.status_code == 201
    assert second.json()["data"]["slug"] == "acme-security-2"

    renamed = workspace.client.patch(
        "/api/v1/organizations/current", json={"name": "Acme Labs"}, headers=workspace.headers
    )
    assert renamed.status_code == 200
    assert renamed.json()["data"]["name"] == "Acme Labs"


def test_organization_context_required_and_foreign_org_hidden(workspace, make_client):
    missing = workspace.client.get("/api/v1/projects", headers=workspace.auth)
    assert missing.status_code == 400
    assert missing.json()["error"]["code"] == "organization_required"

    other = new_workspace(make_client, "other-org@example.com", org_name="Other Corp")
    foreign_headers = {"Authorization": f"Bearer {workspace.token}", "X-Organization-Id": other.org_id}
    hidden = workspace.client.get("/api/v1/organizations/current", headers=foreign_headers)
    assert hidden.status_code == 404
    assert hidden.json()["error"]["code"] == "not_found"


def test_invitation_accept_grants_role_and_checks_email(workspace, make_client):
    invitation = workspace.client.post(
        "/api/v1/organizations/current/invitations",
        json={"email": "dev@example.com", "role": "developer"},
        headers=workspace.headers,
    )
    assert invitation.status_code == 201, invitation.text
    data = invitation.json()["data"]
    token = data["token"]
    assert token.startswith("csinv_")
    assert data["role"] == "developer"
    assert data["email"] == "dev@example.com"

    already = workspace.client.post(
        "/api/v1/organizations/current/invitations",
        json={"email": workspace.email, "role": "developer"},
        headers=workspace.headers,
    )
    assert already.status_code == 409
    assert already.json()["error"]["code"] == "already_member"

    wrong_user = register_account(make_client(), "someone-else@example.com")
    mismatch = wrong_user.client.post("/api/v1/invitations/accept", json={"token": token}, headers=wrong_user.auth)
    assert mismatch.status_code == 403
    assert mismatch.json()["error"]["code"] == "invitation_email_mismatch"

    dev = register_account(make_client(), "dev@example.com", full_name="Dev Member")
    accepted = dev.client.post("/api/v1/invitations/accept", json={"token": token}, headers=dev.auth)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["data"]["id"] == workspace.org_id
    assert accepted.json()["data"]["role"] == "developer"

    reused = dev.client.post("/api/v1/invitations/accept", json={"token": token}, headers=dev.auth)
    assert reused.status_code == 400
    assert reused.json()["error"]["code"] == "invalid_invitation"

    invalid = dev.client.post("/api/v1/invitations/accept", json={"token": "csinv_" + "y" * 30}, headers=dev.auth)
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "invalid_invitation"

    # Developer cannot see admin-only surfaces.
    dev_headers = {"Authorization": f"Bearer {dev.token}", "X-Organization-Id": workspace.org_id}
    assert dev.client.get("/api/v1/organizations/current/invitations", headers=dev_headers).status_code == 403
    assert dev.client.get("/api/v1/organizations/current/audit-logs", headers=dev_headers).status_code == 403
    assert dev.client.patch("/api/v1/organizations/current", json={"name": "Nope"}, headers=dev_headers).status_code == 403


def test_invitation_listing_and_revocation(workspace):
    created = workspace.client.post(
        "/api/v1/organizations/current/invitations",
        json={"email": "pending@example.com", "role": "admin"},
        headers=workspace.headers,
    )
    assert created.status_code == 201
    invitation_id = created.json()["data"]["id"]

    listed = workspace.client.get("/api/v1/organizations/current/invitations", headers=workspace.headers)
    assert listed.status_code == 200
    rows = listed.json()["data"]
    assert len(rows) == 1
    assert rows[0]["id"] == invitation_id
    assert "token" not in rows[0]

    revoked = workspace.client.delete(
        f"/api/v1/organizations/current/invitations/{invitation_id}", headers=workspace.headers
    )
    assert revoked.status_code == 204
    assert workspace.client.get("/api/v1/organizations/current/invitations", headers=workspace.headers).json()["data"] == []
    missing = workspace.client.delete(
        f"/api/v1/organizations/current/invitations/{invitation_id}", headers=workspace.headers
    )
    assert missing.status_code == 404


def test_member_role_rules_and_last_owner_protection(workspace, make_client):
    admin, _ = _invite_and_accept(workspace, make_client, email="admin@example.com", role="admin")
    developer, _ = _invite_and_accept(workspace, make_client, email="developer@example.com", role="developer")

    members = workspace.client.get("/api/v1/organizations/current/members", headers=workspace.headers)
    assert members.status_code == 200
    rows = members.json()["data"]
    by_email = {row["email"]: row for row in rows}
    assert len(rows) == 3
    assert by_email[workspace.email]["is_self"] is True
    assert by_email[workspace.email]["role"] == "owner"
    assert by_email[developer.email]["role"] == "developer"

    owner_member_id = by_email[workspace.email]["id"]
    admin_member_id = by_email[admin.email]["id"]
    developer_member_id = by_email[developer.email]["id"]

    # The only owner cannot demote themselves.
    demote = workspace.client.patch(
        f"/api/v1/organizations/current/members/{owner_member_id}",
        json={"role": "admin"},
        headers=workspace.headers,
    )
    assert demote.status_code == 409
    assert demote.json()["error"]["code"] == "last_owner"

    # Admins cannot grant the owner role, nor modify owners.
    grant_owner = admin.client.patch(
        f"/api/v1/organizations/current/members/{developer_member_id}",
        json={"role": "owner"},
        headers=admin.headers,
    )
    assert grant_owner.status_code == 403
    assert grant_owner.json()["error"]["code"] == "insufficient_role"

    touch_owner = admin.client.patch(
        f"/api/v1/organizations/current/members/{owner_member_id}",
        json={"role": "developer"},
        headers=admin.headers,
    )
    assert touch_owner.status_code == 403

    # Admin can promote a developer to admin.
    promote = admin.client.patch(
        f"/api/v1/organizations/current/members/{developer_member_id}",
        json={"role": "admin"},
        headers=admin.headers,
    )
    assert promote.status_code == 200
    assert promote.json()["data"]["role"] == "admin"

    # An admin cannot remove another admin; only an owner can.
    admin_remove_admin = admin.client.delete(
        f"/api/v1/organizations/current/members/{developer_member_id}", headers=admin.headers
    )
    assert admin_remove_admin.status_code == 403

    # Owner promotes admin to owner, then the original owner can step down.
    owner_promote = workspace.client.patch(
        f"/api/v1/organizations/current/members/{admin_member_id}",
        json={"role": "owner"},
        headers=workspace.headers,
    )
    assert owner_promote.status_code == 200
    step_down = workspace.client.patch(
        f"/api/v1/organizations/current/members/{owner_member_id}",
        json={"role": "admin"},
        headers=workspace.headers,
    )
    assert step_down.status_code == 200

    # The remaining owner removes the developer-turned-admin, then the admin.
    remove_dev = admin.client.delete(
        f"/api/v1/organizations/current/members/{developer_member_id}", headers=admin.headers
    )
    assert remove_dev.status_code == 204
    remove_former_owner = admin.client.delete(
        f"/api/v1/organizations/current/members/{owner_member_id}", headers=admin.headers
    )
    assert remove_former_owner.status_code == 204

    remaining = admin.client.get("/api/v1/organizations/current/members", headers=admin.headers)
    assert [row["email"] for row in remaining.json()["data"]] == [admin.email]


def test_removed_member_loses_access_and_invitations_are_org_scoped(workspace, make_client):
    developer, invitation = _invite_and_accept(workspace, make_client, email="to-remove@example.com", role="developer")

    other = new_workspace(make_client, "another-owner@example.com", org_name="Another Org")
    cross = other.client.delete(
        f"/api/v1/organizations/current/invitations/{invitation['id']}", headers=other.headers
    )
    assert cross.status_code == 404

    members = workspace.client.get("/api/v1/organizations/current/members", headers=workspace.headers).json()["data"]
    developer_member = next(row for row in members if row["email"] == developer.email)
    removed = workspace.client.delete(
        f"/api/v1/organizations/current/members/{developer_member['id']}", headers=workspace.headers
    )
    assert removed.status_code == 204
    assert developer.client.get("/api/v1/organizations/current", headers=developer.headers).status_code == 404


def test_audit_logs_filter_and_pagination(workspace):
    workspace.client.patch("/api/v1/organizations/current", json={"name": "Audited Org"}, headers=workspace.headers)
    workspace.client.post("/api/v1/projects", json={"name": "Audit Project"}, headers=workspace.headers)

    logs = workspace.client.get("/api/v1/organizations/current/audit-logs", headers=workspace.headers)
    assert logs.status_code == 200
    body = logs.json()
    actions = [entry["action"] for entry in body["data"]]
    assert "organization.created" in actions
    assert "organization.updated" in actions
    assert "project.created" in actions
    assert body["meta"]["total"] == len(body["data"])
    assert body["meta"]["limit"] == 50
    assert body["meta"]["offset"] == 0

    filtered = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=project.created", headers=workspace.headers
    )
    assert filtered.status_code == 200
    assert [entry["action"] for entry in filtered.json()["data"]] == ["project.created"]

    paged = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?limit=1&offset=0", headers=workspace.headers
    )
    assert len(paged.json()["data"]) == 1
    assert paged.json()["meta"]["limit"] == 1
