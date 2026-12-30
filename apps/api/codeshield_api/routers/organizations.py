"""Organizations, members, invitations and audit logs."""

from __future__ import annotations

import re
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ..audit import client_ip, record_audit
from ..db import get_db, utcnow
from ..deps import (
    ADMIN_ROLES,
    ROLE_OWNER,
    OrgContext,
    get_current_user,
    get_org_context,
    parse_uuid,
    require_roles,
)
from ..errors import ApiError
from ..models import (
    AuditLog,
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    User,
)
from ..ratelimit import enforce_rate_limit
from ..schemas import (
    InvitationAccept,
    InvitationCreate,
    MemberRoleUpdate,
    OrganizationCreate,
    OrganizationUpdate,
)
from ..security import generate_opaque_token, hash_opaque_token
from ..serializers import (
    audit_log_public,
    invitation_public,
    organization_public,
)

router = APIRouter(tags=["organizations"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:60] or "org"


def _unique_slug(db: Session, base: str) -> str:
    slug = base
    suffix = 1
    while db.execute(select(Organization.id).where(Organization.slug == slug)).first() is not None:
        suffix += 1
        tail = f"-{suffix}"
        slug = f"{base[: 60 - len(tail)]}{tail}"
    return slug


@router.post("/organizations", status_code=201)
def create_organization(
    payload: OrganizationCreate,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("org_create", str(user.id), limit=10, window_seconds=3600)
    now = utcnow()
    existing = db.execute(select(func.count(OrganizationMember.id)).where(OrganizationMember.user_id == user.id)).scalar_one()
    if existing >= 25:
        raise ApiError(400, "organization_limit", "You have reached the maximum number of organizations.")
    org = Organization(
        name=payload.name,
        slug=_unique_slug(db, _slugify(payload.name)),
        created_by_user_id=user.id,
        created_at=now,
        updated_at=now,
    )
    db.add(org)
    db.flush()
    member = OrganizationMember(organization_id=org.id, user_id=user.id, role=ROLE_OWNER, created_at=now, updated_at=now)
    db.add(member)
    record_audit(
        db,
        action="organization.created",
        target_type="organization",
        target_id=org.id,
        organization_id=org.id,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"name": org.name},
        request=request,
    )
    db.commit()
    return {"data": organization_public(org, role=ROLE_OWNER)}


@router.get("/organizations")
def list_organizations(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    rows = db.execute(
        select(Organization, OrganizationMember.role)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .where(OrganizationMember.user_id == user.id)
        .order_by(Organization.created_at.asc())
    ).all()
    return {"data": [organization_public(org, role=role) for org, role in rows]}


@router.get("/organizations/current")
def get_current_organization(ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    member_count = db.execute(
        select(func.count(OrganizationMember.id)).where(OrganizationMember.organization_id == ctx.organization_id)
    ).scalar_one()
    payload = organization_public(ctx.organization, role=ctx.role)
    payload["member_count"] = int(member_count)
    return {"data": payload}


@router.patch("/organizations/current")
def update_current_organization(
    payload: OrganizationUpdate,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    org = ctx.organization
    org.name = payload.name
    record_audit(
        db,
        action="organization.updated",
        target_type="organization",
        target_id=org.id,
        organization_id=org.id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"name": org.name},
        request=request,
    )
    db.commit()
    return {"data": organization_public(org, role=ctx.role)}


# ---- Members ---------------------------------------------------------------


@router.get("/organizations/current/members")
def list_members(ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    rows = db.execute(
        select(OrganizationMember, User)
        .join(User, User.id == OrganizationMember.user_id)
        .where(OrganizationMember.organization_id == ctx.organization_id)
        .order_by(OrganizationMember.created_at.asc())
    ).all()
    data = [
        {
            "id": str(member.id),
            "user_id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "role": member.role,
            "is_active": user.is_active,
            "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
            "joined_at": member.created_at.isoformat(),
            "is_self": user.id == ctx.user_id,
        }
        for member, user in rows
    ]
    return {"data": data}


def _count_owners(db: Session, organization_id: uuid.UUID) -> int:
    return int(
        db.execute(
            select(func.count(OrganizationMember.id)).where(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.role == ROLE_OWNER,
            )
        ).scalar_one()
    )


@router.patch("/organizations/current/members/{member_id}")
def update_member_role(
    member_id: str,
    payload: MemberRoleUpdate,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    mid = parse_uuid(member_id, "member_id")
    member = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.id == mid, OrganizationMember.organization_id == ctx.organization_id
        )
    ).scalar_one_or_none()
    if member is None:
        raise ApiError(404, "not_found", "Member not found.")
    if payload.role == ROLE_OWNER and ctx.role != ROLE_OWNER:
        raise ApiError(403, "insufficient_role", "Only an owner can grant the owner role.")
    if member.role == ROLE_OWNER and payload.role != ROLE_OWNER:
        if ctx.role != ROLE_OWNER:
            raise ApiError(403, "insufficient_role", "Only an owner can change an owner's role.")
        if _count_owners(db, ctx.organization_id) <= 1:
            raise ApiError(409, "last_owner", "The organization must keep at least one owner.")
    if member.user_id == ctx.user_id and payload.role != ctx.role and ctx.role == ROLE_OWNER:
        if _count_owners(db, ctx.organization_id) <= 1 and payload.role != ROLE_OWNER:
            raise ApiError(409, "last_owner", "The organization must keep at least one owner.")
    previous = member.role
    member.role = payload.role
    record_audit(
        db,
        action="member.role_updated",
        target_type="member",
        target_id=member.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"previous_role": previous, "new_role": payload.role},
        request=request,
    )
    db.commit()
    return {"data": {"id": str(member.id), "user_id": str(member.user_id), "role": member.role}}


@router.delete("/organizations/current/members/{member_id}", status_code=204)
def remove_member(
    member_id: str,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> Response:
    mid = parse_uuid(member_id, "member_id")
    member = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.id == mid, OrganizationMember.organization_id == ctx.organization_id
        )
    ).scalar_one_or_none()
    if member is None:
        raise ApiError(404, "not_found", "Member not found.")
    if member.role == ROLE_OWNER:
        if ctx.role != ROLE_OWNER:
            raise ApiError(403, "insufficient_role", "Only an owner can remove an owner.")
        if _count_owners(db, ctx.organization_id) <= 1:
            raise ApiError(409, "last_owner", "The organization must keep at least one owner.")
    if member.role == "admin" and ctx.role != ROLE_OWNER and member.user_id != ctx.user_id:
        raise ApiError(403, "insufficient_role", "Only an owner can remove an admin.")
    if member.user_id == ctx.user_id and member.role == ROLE_OWNER and _count_owners(db, ctx.organization_id) <= 1:
        raise ApiError(409, "last_owner", "The organization must keep at least one owner.")
    record_audit(
        db,
        action="member.removed",
        target_type="member",
        target_id=member.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"user_id": str(member.user_id), "role": member.role},
        request=request,
    )
    db.delete(member)
    db.commit()
    return Response(status_code=204)


# ---- Invitations -----------------------------------------------------------


@router.post("/organizations/current/invitations", status_code=201)
def create_invitation(
    payload: InvitationCreate,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("invitation_create", str(ctx.organization_id), limit=60, window_seconds=3600)
    email = payload.email.strip().lower()
    existing_member = db.execute(
        select(OrganizationMember)
        .join(User, User.id == OrganizationMember.user_id)
        .where(OrganizationMember.organization_id == ctx.organization_id, User.email == email)
    ).first()
    if existing_member is not None:
        raise ApiError(409, "already_member", "That user is already a member of this organization.")
    now = utcnow()
    raw_token = generate_opaque_token("csinv_")
    invitation = OrganizationInvitation(
        organization_id=ctx.organization_id,
        email=email,
        role=payload.role,
        token_hash=hash_opaque_token(raw_token),
        invited_by_user_id=ctx.user_id,
        expires_at=now + timedelta(days=7),
        created_at=now,
    )
    db.add(invitation)
    db.flush()
    record_audit(
        db,
        action="invitation.created",
        target_type="invitation",
        target_id=invitation.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"email": email, "role": payload.role, "delivery": "email_not_configured"},
        request=request,
    )
    db.commit()
    return {"data": invitation_public(invitation, token=raw_token)}


@router.get("/organizations/current/invitations")
def list_invitations(ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)), db: Session = Depends(get_db)) -> dict:
    rows = db.execute(
        select(OrganizationInvitation)
        .where(OrganizationInvitation.organization_id == ctx.organization_id)
        .order_by(OrganizationInvitation.created_at.desc())
        .limit(100)
    ).scalars()
    return {"data": [invitation_public(row) for row in rows]}


@router.delete("/organizations/current/invitations/{invitation_id}", status_code=204)
def revoke_invitation(
    invitation_id: str,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> Response:
    iid = parse_uuid(invitation_id, "invitation_id")
    invitation = db.execute(
        select(OrganizationInvitation).where(
            OrganizationInvitation.id == iid, OrganizationInvitation.organization_id == ctx.organization_id
        )
    ).scalar_one_or_none()
    if invitation is None:
        raise ApiError(404, "not_found", "Invitation not found.")
    if invitation.accepted_at is not None:
        raise ApiError(409, "already_accepted", "Invitation was already accepted.")
    record_audit(
        db,
        action="invitation.revoked",
        target_type="invitation",
        target_id=invitation.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"email": invitation.email},
        request=request,
    )
    db.delete(invitation)
    db.commit()
    return Response(status_code=204)


@router.post("/invitations/accept")
def accept_invitation(
    payload: InvitationAccept,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    now = utcnow()
    invitation = db.execute(
        select(OrganizationInvitation).where(
            OrganizationInvitation.token_hash == hash_opaque_token(payload.token)
        )
    ).scalar_one_or_none()
    if invitation is None or invitation.accepted_at is not None or invitation.expires_at <= now:
        raise ApiError(400, "invalid_invitation", "This invitation is invalid, expired, or already used.")
    if invitation.email.lower() != user.email.lower():
        raise ApiError(403, "invitation_email_mismatch", "This invitation was issued to a different email address.")
    existing = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == invitation.organization_id,
            OrganizationMember.user_id == user.id,
        )
    ).scalar_one_or_none()
    if existing is None:
        existing = OrganizationMember(
            organization_id=invitation.organization_id,
            user_id=user.id,
            role=invitation.role,
            created_at=now,
            updated_at=now,
        )
        db.add(existing)
    else:
        existing.role = invitation.role
    invitation.accepted_at = now
    invitation.accepted_by_user_id = user.id
    org = db.get(Organization, invitation.organization_id)
    record_audit(
        db,
        action="invitation.accepted",
        target_type="invitation",
        target_id=invitation.id,
        organization_id=invitation.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"role": invitation.role},
        request=request,
    )
    db.commit()
    return {"data": organization_public(org, role=invitation.role)}


# ---- Audit logs ------------------------------------------------------------


@router.get("/organizations/current/audit-logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None, max_length=80),
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    base = select(AuditLog).where(AuditLog.organization_id == ctx.organization_id)
    if action:
        base = base.where(AuditLog.action == action)
    total = int(db.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    rows = db.execute(base.order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)).scalars()
    return {"data": [audit_log_public(row) for row in rows], "meta": {"total": total, "limit": limit, "offset": offset}}
