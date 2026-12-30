"""Authentication lifecycle: registration, login, refresh rotation, logout, password reset."""

from __future__ import annotations

from codeshield_api.db import SessionLocal
from codeshield_api.models import User
from sqlalchemy import select

from conftest import STRONG_PASSWORD, register_account, new_workspace


def test_register_returns_token_and_sets_refresh_cookie(make_client):
    client = make_client()
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "New.User@Example.com", "password": STRONG_PASSWORD, "full_name": "New  User"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] > 0
    assert body["user"]["email"] == "new.user@example.com"
    assert body["user"]["full_name"] == "New User"
    assert body["organizations"] == []
    assert "password" not in str(body).lower() or "password_hash" not in body
    cookie = response.headers.get("set-cookie", "")
    assert "codeshield_refresh=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie.lower() or "samesite=strict" in cookie.lower()
    assert "Path=/api/v1/auth" in cookie


def test_register_rejects_weak_password_and_duplicate_email(make_client):
    client = make_client()
    weak = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@example.com", "password": "short", "full_name": "Weak User"},
    )
    assert weak.status_code == 400
    assert weak.json()["error"]["code"] == "weak_password"

    first = client.post(
        "/api/v1/auth/register",
        json={"email": "dup@example.com", "password": STRONG_PASSWORD, "full_name": "Dup User"},
    )
    assert first.status_code == 201
    duplicate = client.post(
        "/api/v1/auth/register",
        json={"email": "DUP@example.com", "password": STRONG_PASSWORD, "full_name": "Dup User"},
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "email_taken"


def test_login_me_and_invalid_credentials(make_client):
    client = make_client()
    register_account(client, "login@example.com", full_name="Login User")
    client.cookies.clear()

    bad = client.post("/api/v1/auth/login", json={"email": "login@example.com", "password": "Wrong-Password-123!"})
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "invalid_credentials"

    unknown = client.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": STRONG_PASSWORD})
    assert unknown.status_code == 401
    assert unknown.json()["error"]["code"] == "invalid_credentials"

    good = client.post("/api/v1/auth/login", json={"email": "login@example.com", "password": STRONG_PASSWORD})
    assert good.status_code == 200
    token = good.json()["access_token"]

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "login@example.com"
    assert me.json()["organizations"] == []

    unauthenticated = client.get("/api/v1/auth/me")
    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["error"]["code"] == "unauthorized"


def test_inactive_user_cannot_login(make_client):
    client = make_client()
    register_account(client, "disabled@example.com")
    session = SessionLocal()
    try:
        user = session.execute(select(User).where(User.email == "disabled@example.com")).scalar_one()
        user.is_active = False
        session.commit()
    finally:
        session.close()
    client.cookies.clear()
    response = client.post("/api/v1/auth/login", json={"email": "disabled@example.com", "password": STRONG_PASSWORD})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_credentials"


def test_refresh_rotates_and_replayed_token_revokes_all_sessions(make_client):
    client = make_client()
    registered = register_account(client, "rotate@example.com")
    first_access = registered.token
    old_refresh = client.cookies.get("codeshield_refresh")
    assert old_refresh

    refreshed = client.post("/api/v1/auth/refresh")
    assert refreshed.status_code == 200, refreshed.text
    new_access = refreshed.json()["access_token"]
    new_refresh = client.cookies.get("codeshield_refresh")
    assert new_refresh and new_refresh != old_refresh

    # The rotated (old) refresh token is rejected and revokes every live session.
    client.cookies.clear()
    client.cookies.set("codeshield_refresh", old_refresh, path="/api/v1/auth")
    replay = client.post("/api/v1/auth/refresh")
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "invalid_session"

    client.cookies.clear()
    revoked_access = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new_access}"})
    assert revoked_access.status_code == 401
    first_access_attempt = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {first_access}"})
    assert first_access_attempt.status_code == 401

    # A fresh login still works after the replay lockout.
    relogin = client.post("/api/v1/auth/login", json={"email": "rotate@example.com", "password": STRONG_PASSWORD})
    assert relogin.status_code == 200


def test_refresh_without_cookie_returns_refresh_required(make_client):
    client = make_client()
    register_account(client, "nocookie@example.com")
    client.cookies.clear()
    response = client.post("/api/v1/auth/refresh")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "refresh_required"


def test_logout_revokes_session_and_clears_cookie(make_client):
    client = make_client()
    ws = register_account(client, "logout@example.com")
    sessions = client.get("/api/v1/auth/sessions", headers=ws.auth)
    assert sessions.status_code == 200
    assert len(sessions.json()["data"]) == 1

    logged_out = client.post("/api/v1/auth/logout")
    assert logged_out.status_code == 204
    cleared = logged_out.headers.get("set-cookie", "")
    assert "codeshield_refresh=" in cleared

    after = client.get("/api/v1/auth/me", headers=ws.auth)
    assert after.status_code == 401

    client.cookies.clear()
    refresh = client.post("/api/v1/auth/refresh")
    assert refresh.status_code == 401


def test_session_listing_and_revocation(make_client):
    client = make_client()
    ws = register_account(client, "sessions@example.com")
    second = client.post("/api/v1/auth/login", json={"email": "sessions@example.com", "password": STRONG_PASSWORD})
    assert second.status_code == 200
    second_access = second.json()["access_token"]

    listed = client.get("/api/v1/auth/sessions", headers=ws.auth)
    assert listed.status_code == 200
    rows = listed.json()["data"]
    assert len(rows) == 2
    assert all("token_hash" not in row for row in rows)

    target = rows[0]["id"]
    removed = client.delete(f"/api/v1/auth/sessions/{target}", headers=ws.auth)
    assert removed.status_code == 204

    # One of the two access tokens is now tied to a revoked session.
    statuses = {
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {second_access}"}).status_code,
        client.get("/api/v1/auth/me", headers=ws.auth).status_code,
    }
    assert statuses == {200, 401}

    other = new_workspace(make_client, "other-session@example.com", org_name=None)
    foreign = other.client.delete(f"/api/v1/auth/sessions/{rows[1]['id']}", headers=other.auth)
    assert foreign.status_code == 404


def test_password_reset_flow_revokes_sessions(make_client):
    client = make_client()
    ws = register_account(client, "reset@example.com")
    client.cookies.clear()

    unknown = client.post("/api/v1/auth/password-reset/request", json={"email": "missing@example.com"})
    assert unknown.status_code == 200
    assert unknown.json()["status"] == "accepted"
    assert "reset_token" not in unknown.json()

    requested = client.post("/api/v1/auth/password-reset/request", json={"email": "reset@example.com"})
    assert requested.status_code == 200
    body = requested.json()
    assert body["delivery"] == "email_not_configured"
    token = body["reset_token"]
    assert token.startswith("cspr_")

    weak = client.post("/api/v1/auth/password-reset/confirm", json={"token": token, "new_password": "short"})
    assert weak.status_code == 400
    assert weak.json()["error"]["code"] == "weak_password"

    new_password = "Brand-New-Passphrase-42!"
    confirmed = client.post("/api/v1/auth/password-reset/confirm", json={"token": token, "new_password": new_password})
    assert confirmed.status_code == 200
    assert confirmed.json()["status"] == "password_updated"

    reused = client.post("/api/v1/auth/password-reset/confirm", json={"token": token, "new_password": new_password})
    assert reused.status_code == 400
    assert reused.json()["error"]["code"] == "invalid_reset_token"

    invalid = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": "cspr_" + "x" * 40, "new_password": new_password},
    )
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "invalid_reset_token"

    # Existing access token was revoked by the password reset.
    assert client.get("/api/v1/auth/me", headers=ws.auth).status_code == 401

    old_login = client.post("/api/v1/auth/login", json={"email": "reset@example.com", "password": STRONG_PASSWORD})
    assert old_login.status_code == 401
    new_login = client.post("/api/v1/auth/login", json={"email": "reset@example.com", "password": new_password})
    assert new_login.status_code == 200
