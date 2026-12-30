"""Authentication: register, login, refresh sessions, logout and password reset."""

from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..audit import client_ip, record_audit, user_agent
from ..config import get_settings
from ..db import get_db, utcnow
from ..deps import get_current_user
from ..errors import ApiError
from ..models import (
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    PasswordResetToken,
    User,
    UserSession,
)
from ..ratelimit import enforce_rate_limit
from ..schemas import (
    LoginRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    RegisterRequest,
)
from ..security import (
    PasswordPolicyError,
    create_access_token,
    generate_opaque_token,
    hash_opaque_token,
    hash_password,
    password_needs_rehash,
    validate_password_strength,
    verify_password,
)
from ..serializers import (
    invitation_public,
    organization_public,
    session_public,
    user_public,
)

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE = "codeshield_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def _set_refresh_cookie(response: Response, token: str, max_age: int) -> None:
    settings = get_settings()
    response.set_cookie(
        key=REFRESH_COOKIE,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path=REFRESH_COOKIE_PATH,
    )


def _clear_refresh_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(key=REFRESH_COOKIE, path=REFRESH_COOKIE_PATH, httponly=True, secure=settings.cookie_secure, samesite="strict")


def _issue_session(
    db: Session,
    user: User,
    request: Request,
    response: Response,
) -> tuple[str, int]:
    settings = get_settings()
    refresh_token = generate_opaque_token("csr_")
    now = utcnow()
    session = UserSession(
        user_id=user.id,
        token_hash=hash_opaque_token(refresh_token),
        expires_at=now + timedelta(days=settings.refresh_token_ttl_days),
        user_agent=user_agent(request),
        ip_address=client_ip(request),
        created_at=now,
        last_used_at=now,
    )
    db.add(session)
    db.flush()
    access_token, ttl = create_access_token(str(user.id), session_id=str(session.id))
    _set_refresh_cookie(response, refresh_token, settings.refresh_token_ttl_days * 86400)
    return access_token, ttl


def _active_organizations(db: Session, user_id: uuid.UUID) -> list[dict]:
    rows = db.execute(
        select(Organization, OrganizationMember.role)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .where(OrganizationMember.user_id == user_id)
        .order_by(Organization.created_at.asc())
    ).all()
    return [organization_public(org, role=role) for org, role in rows]


def _auth_payload(db: Session, user: User, access_token: str, ttl: int) -> dict:
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ttl,
        "user": user_public(user),
        "organizations": _active_organizations(db, user.id),
    }


@router.post("/register", status_code=201)
def register(payload: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    enforce_rate_limit("auth_register", client_ip(request) or "unknown", limit=10, window_seconds=3600)
    try:
        validate_password_strength(payload.password)
    except PasswordPolicyError as exc:
        raise ApiError(400, "weak_password", exc.message) from exc
    email = payload.email.strip().lower()
    existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if existing is not None:
        raise ApiError(409, "email_taken", "An account with this email already exists.")
    now = utcnow()
    user = User(
        email=email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name,
        is_active=True,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    db.flush()
    access_token, ttl = _issue_session(db, user, request, response)
    record_audit(
        db,
        action="auth.register",
        target_type="user",
        target_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    db.commit()
    return _auth_payload(db, user, access_token, ttl)


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    email = payload.email.strip().lower()
    ip = client_ip(request) or "unknown"
    enforce_rate_limit("auth_login_ip", ip, limit=30, window_seconds=900)
    enforce_rate_limit("auth_login_email", email, limit=10, window_seconds=900)
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if user is None or not verify_password(payload.password, None if user is None else user.password_hash):
        raise ApiError(401, "invalid_credentials", "Invalid email or password.")
    if not user.is_active:
        raise ApiError(401, "invalid_credentials", "Invalid email or password.")
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    user.last_login_at = utcnow()
    access_token, ttl = _issue_session(db, user, request, response)
    record_audit(
        db,
        action="auth.login",
        target_type="user",
        target_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    db.commit()
    return _auth_payload(db, user, access_token, ttl)


@router.post("/refresh")
def refresh(request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    token = request.cookies.get(REFRESH_COOKIE)
    if not token:
        raise ApiError(401, "refresh_required", "No active session. Please sign in.")
    session = db.execute(
        select(UserSession).where(UserSession.token_hash == hash_opaque_token(token))
    ).scalar_one_or_none()
    now = utcnow()
    if session is None:
        _clear_refresh_cookie(response)
        raise ApiError(401, "invalid_session", "Session is invalid. Please sign in again.")
    if session.revoked_at is not None:
        # A rotated/revoked token was replayed: revoke every session for this user.
        db.execute(
            update(UserSession)
            .where(UserSession.user_id == session.user_id, UserSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        db.commit()
        _clear_refresh_cookie(response)
        raise ApiError(401, "invalid_session", "Session is no longer valid. Please sign in again.")
    if session.expires_at <= now:
        _clear_refresh_cookie(response)
        raise ApiError(401, "session_expired", "Session has expired. Please sign in again.")
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        _clear_refresh_cookie(response)
        raise ApiError(401, "invalid_session", "Account is not available.")
    # Rotate the refresh token on every use.
    session.revoked_at = now
    refresh_token = generate_opaque_token("csr_")
    new_session = UserSession(
        user_id=user.id,
        token_hash=hash_opaque_token(refresh_token),
        expires_at=now + timedelta(days=settings.refresh_token_ttl_days),
        user_agent=user_agent(request),
        ip_address=client_ip(request),
        created_at=now,
        last_used_at=now,
    )
    db.add(new_session)
    db.flush()
    access_token, ttl = create_access_token(str(user.id), session_id=str(new_session.id))
    _set_refresh_cookie(response, refresh_token, settings.refresh_token_ttl_days * 86400)
    db.commit()
    return _auth_payload(db, user, access_token, ttl)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> Response:
    token = request.cookies.get(REFRESH_COOKIE)
    if token:
        session = db.execute(
            select(UserSession).where(UserSession.token_hash == hash_opaque_token(token))
        ).scalar_one_or_none()
        if session is not None and session.revoked_at is None:
            session.revoked_at = utcnow()
            record_audit(db, action="auth.logout", target_type="session", target_id=session.id, actor_user_id=session.user_id, request=request)
            db.commit()
    _clear_refresh_cookie(response)
    response.status_code = 204
    return response


@router.get("/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    return {"user": user_public(user), "organizations": _active_organizations(db, user.id)}


@router.post("/password-reset/request")
def request_password_reset(payload: PasswordResetRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    enforce_rate_limit("auth_pwreset_ip", client_ip(request) or "unknown", limit=10, window_seconds=3600)
    email = payload.email.strip().lower()
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    body: dict = {"status": "accepted", "message": "If an account exists for that email, reset instructions have been created."}
    if user is not None and user.is_active:
        settings = get_settings()
        now = utcnow()
        raw_token = generate_opaque_token("cspr_")
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_opaque_token(raw_token),
                expires_at=now + timedelta(minutes=30),
                requested_ip=client_ip(request),
                created_at=now,
            )
        )
        record_audit(db, action="auth.password_reset_requested", target_type="user", target_id=user.id, actor_user_id=user.id, actor_email=user.email, request=request)
        db.commit()
        if settings.expose_password_reset_token:
            # Local/dev only: SMTP is not configured, so the link is surfaced for the operator.
            body["delivery"] = "email_not_configured"
            body["reset_token"] = raw_token
        else:
            body["delivery"] = "email_not_configured"
    else:
        db.commit()
    return body


@router.post("/password-reset/confirm")
def confirm_password_reset(payload: PasswordResetConfirm, request: Request, db: Session = Depends(get_db)) -> dict:
    enforce_rate_limit("auth_pwreset_confirm", client_ip(request) or "unknown", limit=20, window_seconds=3600)
    try:
        validate_password_strength(payload.new_password)
    except PasswordPolicyError as exc:
        raise ApiError(400, "weak_password", exc.message) from exc
    now = utcnow()
    reset = db.execute(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_opaque_token(payload.token))
    ).scalar_one_or_none()
    if reset is None or reset.used_at is not None or reset.expires_at <= now:
        raise ApiError(400, "invalid_reset_token", "This reset link is invalid or has expired.")
    user = db.get(User, reset.user_id)
    if user is None or not user.is_active:
        raise ApiError(400, "invalid_reset_token", "This reset link is invalid or has expired.")
    user.password_hash = hash_password(payload.new_password)
    reset.used_at = now
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    record_audit(db, action="auth.password_reset_completed", target_type="user", target_id=user.id, actor_user_id=user.id, actor_email=user.email, request=request)
    db.commit()
    return {"status": "password_updated", "message": "Password updated. Sign in with your new password."}


@router.get("/sessions")
def list_sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    now = utcnow()
    rows = db.execute(
        select(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None), UserSession.expires_at > now)
        .order_by(UserSession.created_at.desc())
    ).scalars()
    return {"data": [session_public(row) for row in rows]}


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    try:
        sid = uuid.UUID(session_id)
    except ValueError as exc:
        raise ApiError(400, "invalid_identifier", "session_id must be a valid UUID.") from exc
    session = db.get(UserSession, sid)
    if session is None or session.user_id != user.id:
        raise ApiError(404, "not_found", "Session not found.")
    if session.revoked_at is None:
        session.revoked_at = utcnow()
        record_audit(db, action="auth.session_revoked", target_type="session", target_id=session.id, actor_user_id=user.id, actor_email=user.email)
        db.commit()
    return Response(status_code=204)
