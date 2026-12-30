"""Authentication and organization-context dependencies."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db, utcnow
from .errors import ApiError
from .models import Organization, OrganizationMember, User, UserSession
from .security import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False, description="JWT access token")

ROLE_OWNER = "owner"
ROLE_ADMIN = "admin"
ROLE_DEVELOPER = "developer"
ALL_ROLES = (ROLE_OWNER, ROLE_ADMIN, ROLE_DEVELOPER)
ADMIN_ROLES = (ROLE_OWNER, ROLE_ADMIN)


@dataclass(frozen=True)
class OrgContext:
    user: User
    organization: Organization
    membership: OrganizationMember

    @property
    def role(self) -> str:
        return self.membership.role

    @property
    def organization_id(self) -> uuid.UUID:
        return self.organization.id

    @property
    def user_id(self) -> uuid.UUID:
        return self.user.id


def _unauthorized(message: str = "Authentication required.") -> ApiError:
    return ApiError(401, "unauthorized", message, headers={"WWW-Authenticate": "Bearer"})


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise _unauthorized()
    try:
        payload = decode_access_token(credentials.credentials)
    except ValueError as exc:
        message = "Access token has expired." if str(exc) == "expired" else "Invalid access token."
        raise _unauthorized(message) from exc
    try:
        user_id = uuid.UUID(payload["sub"])
    except (ValueError, KeyError) as exc:
        raise _unauthorized("Invalid access token.") from exc

    # Access tokens issued for a refresh session become invalid once that
    # session is revoked (logout, rotation, password reset).
    session_id = payload.get("sid")
    if session_id:
        try:
            sid = uuid.UUID(str(session_id))
        except ValueError as exc:
            raise _unauthorized("Invalid access token.") from exc
        session = db.get(UserSession, sid)
        if (
            session is None
            or session.user_id != user_id
            or session.revoked_at is not None
            or session.expires_at <= utcnow()
        ):
            raise _unauthorized("Session is no longer valid. Please sign in again.")

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized("Account is not available.")
    return user


def require_membership(
    db: Session,
    user: User,
    organization_id: uuid.UUID,
    roles: tuple[str, ...] | None = None,
) -> tuple[Organization, OrganizationMember]:
    row = db.execute(
        select(Organization, OrganizationMember)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .where(Organization.id == organization_id, OrganizationMember.user_id == user.id)
    ).first()
    if row is None:
        # Do not reveal whether the organization exists.
        raise ApiError(404, "not_found", "Organization not found.")
    organization, membership = row
    if roles is not None and membership.role not in roles:
        raise ApiError(403, "insufficient_role", "Your role does not permit this action.")
    return organization, membership


def get_org_context(
    x_organization_id: str | None = Header(default=None, alias="X-Organization-Id"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OrgContext:
    if not x_organization_id:
        raise ApiError(400, "organization_required", "The X-Organization-Id header is required.")
    try:
        org_id = uuid.UUID(x_organization_id)
    except ValueError as exc:
        raise ApiError(400, "invalid_organization_id", "X-Organization-Id must be a UUID.") from exc
    organization, membership = require_membership(db, user, org_id)
    return OrgContext(user=user, organization=organization, membership=membership)


def require_roles(*roles: str) -> Callable[..., OrgContext]:
    def dependency(ctx: OrgContext = Depends(get_org_context)) -> OrgContext:
        if ctx.role not in roles:
            raise ApiError(403, "insufficient_role", "Your role does not permit this action.")
        return ctx

    return dependency


def parse_uuid(value: str, field: str = "id") -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ApiError(400, "invalid_identifier", f"{field} must be a valid UUID.") from exc


def request_context(request: Request) -> dict[str, str | None]:
    return {
        "ip": request.client.host if request.client else None,
        "user_agent": request.headers.get("user-agent", "")[:300],
    }
