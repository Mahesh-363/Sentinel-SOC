"""Organizations, member invitations, and tenant workspace management."""
import re
import secrets
from datetime import datetime, timedelta
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.dependencies import get_current_org, get_current_user, normalize_role, require_role
from backend.app.core.detection_engine import seed_default_detection_rules
from backend.app.core.rls_context import is_rls_enforced, set_rls_context
from backend.app.core.security import hash_token
from backend.app.database import get_db
from backend.app.models.auth import Organization, OrganizationInvite, OrganizationMembership, User
from backend.app.schemas.auth import OrganizationCreate, OrganizationOut

router = APIRouter(prefix="/organizations", tags=["Organizations"])

ALLOWED_INVITE_ROLES = {
    "Owner",
    "Admin",
    "Analyst",
    "Viewer",
    "Organization Owner",
    "Organization Administrator",
    "Security Analyst",
}


class InviteMemberRequest(BaseModel):
    email: EmailStr
    role: str = "Analyst"


class InviteAcceptRequest(BaseModel):
    token: str


def _validate_invite_role(role: str) -> str:
    clean = (role or "").strip()
    if clean not in ALLOWED_INVITE_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid role. Choose Owner, Admin, Analyst, or Viewer.",
        )
    return clean


def _assert_can_assign_role(
    db: Session,
    actor_user: User,
    org: Organization,
    target_role: str,
    existing_membership: OrganizationMembership | None = None,
) -> None:
    if actor_user.is_platform_admin:
        return
    actor_membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == actor_user.id,
        OrganizationMembership.organization_id == org.id,
    ).first()
    actor_role = normalize_role(actor_membership.role if actor_membership else None)
    if normalize_role(target_role) == "Owner" and actor_role != "Owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only Organization Owners can invite or assign the Owner role.",
        )
    if existing_membership and normalize_role(existing_membership.role) == "Owner" and actor_role != "Owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only Organization Owners can modify an Owner's role.",
        )


@router.get("", response_model=List[OrganizationOut])
def list_organizations(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.is_platform_admin:
        return db.query(Organization).filter(Organization.is_active == True).all()

    memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
    org_ids = [m.organization_id for m in memberships]
    return db.query(Organization).filter(Organization.id.in_(org_ids), Organization.is_active == True).all()


@router.post("", response_model=OrganizationOut)
def create_organization(payload: OrganizationCreate, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    acct_type = (payload.account_type or "organization").strip().lower()
    if acct_type not in ("individual", "organization"):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="account_type must be 'individual' or 'organization'")

    slug = re.sub(r"[^a-z0-9]+", "-", payload.name.lower()).strip("-") or "org"
    if db.query(Organization).filter(Organization.slug == slug).first():
        slug = f"{slug}-{user.id[:4]}"

    org = Organization(name=payload.name.strip(), slug=slug, account_type=acct_type, demo_mode_enabled=False, is_active=True)
    db.add(org)
    db.flush()
    if is_rls_enforced(db):
        set_rls_context(db, org_id=org.id, user_id=user.id, apply_now=True)

    db.add(OrganizationMembership(user_id=user.id, organization_id=org.id, role="Organization Owner"))
    seed_default_detection_rules(db, org.id)
    record_audit_log(
        db,
        action="ORGANIZATION_CREATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Organization",
        target_id=org.id,
        details=f"Established organization '{org.name}' ({acct_type}).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(org)
    return org


@router.get("/current", response_model=OrganizationOut)
def get_active_organization(org: Organization = Depends(get_current_org)):
    return org


@router.post("/invite", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def invite_member(
    payload: InviteMemberRequest,
    request: Request,
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    role = _validate_invite_role(payload.role)
    _assert_can_assign_role(db, user, org, role)
    clean_email = payload.email.lower().strip()
    target_user = db.query(User).filter(User.email == clean_email).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found. Use /organizations/invites to create an invite token for unregistered users.",
        )

    existing = db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == target_user.id,
        OrganizationMembership.organization_id == org.id,
    ).first()
    _assert_can_assign_role(db, user, org, role, existing_membership=existing)
    if existing:
        old_role = existing.role
        existing.role = role
        record_audit_log(
            db,
            action="USER_ROLE_UPDATED",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="User",
            target_id=target_user.id,
            details=f"Updated {target_user.email} role from {old_role} to {role}.",
            ip_address=get_client_ip(request),
        )
        db.commit()
        return {"status": "updated", "message": f"Updated {target_user.email} role to {role}"}

    db.add(OrganizationMembership(user_id=target_user.id, organization_id=org.id, role=role))
    record_audit_log(
        db,
        action="MEMBER_ADDED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="User",
        target_id=target_user.id,
        details=f"Added {target_user.email} as {role} to {org.name}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "message": f"Added {target_user.email} as {role} to {org.name}"}


@router.get("/invites", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def list_organization_invites(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    invites = (
        db.query(OrganizationInvite)
        .filter(OrganizationInvite.organization_id == org.id)
        .order_by(OrganizationInvite.created_at.desc())
        .all()
    )
    return [
        {
            "id": inv.id,
            "organization_id": inv.organization_id,
            "email": inv.email,
            "role": inv.role,
            "status": inv.status,
            "expires_at": serialize_utc_datetime(inv.expires_at),
            "accepted_at": serialize_utc_datetime(inv.accepted_at),
            "created_at": serialize_utc_datetime(inv.created_at),
        }
        for inv in invites
    ]


@router.post("/invites", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def create_organization_invite(
    payload: InviteMemberRequest,
    request: Request,
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    role = _validate_invite_role(payload.role)
    _assert_can_assign_role(db, user, org, role)
    clean_email = payload.email.lower().strip()
    now = datetime.utcnow()
    raw_token = secrets.token_urlsafe(32)
    invite = OrganizationInvite(
        organization_id=org.id,
        email=clean_email,
        role=role,
        token_hash=hash_token(raw_token),
        invited_by_user_id=user.id,
        status="pending",
        expires_at=now + timedelta(hours=settings.INVITE_TOKEN_TTL_HOURS),
        created_at=now,
    )
    db.add(invite)
    db.flush()

    record_audit_log(
        db,
        action="ORG_INVITE_CREATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="OrganizationInvite",
        target_id=invite.id,
        details=f"Invited {clean_email} with role {role}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {
        "id": invite.id,
        "organization_id": invite.organization_id,
        "email": invite.email,
        "role": invite.role,
        "status": invite.status,
        "invite_token": raw_token,
        "expires_at": serialize_utc_datetime(invite.expires_at),
        "created_at": serialize_utc_datetime(invite.created_at),
    }


@router.post("/invites/accept")
def accept_organization_invite(
    payload: InviteAcceptRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.utcnow()
    inv_hash = hash_token((payload.token or "").strip())
    if is_rls_enforced(db):
        inv_row = db.execute(
            text("SELECT id, organization_id, email, status, expires_at FROM public.org_lookup_invite_by_hash(:th)"),
            {"th": inv_hash},
        ).fetchone()
        if not inv_row or inv_row[3] != "pending" or inv_row[4] <= now:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invite token is invalid or expired")
        if inv_row[2].lower() != user.email.lower():
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This invite belongs to a different email address")
        set_rls_context(db, org_id=inv_row[1], user_id=user.id, apply_now=True)

    invite = (
        db.query(OrganizationInvite)
        .filter(OrganizationInvite.token_hash == inv_hash)
        .with_for_update()
        .first()
    )
    if not invite or invite.status != "pending" or invite.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invite token is invalid or expired")
    if invite.email.lower() != user.email.lower():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This invite belongs to a different email address")
    if (invite.role or "").strip() not in ALLOWED_INVITE_ROLES:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invite specifies an unauthorized role")

    org = db.query(Organization).filter(
        Organization.id == invite.organization_id,
        Organization.is_active == True,
    ).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Organization is inactive or unavailable")

    claimed = (
        db.query(OrganizationInvite)
        .filter(
            OrganizationInvite.id == invite.id,
            OrganizationInvite.organization_id == invite.organization_id,
            OrganizationInvite.status == "pending",
            OrganizationInvite.expires_at > now,
        )
        .update(
            {
                OrganizationInvite.status: "accepted",
                OrganizationInvite.accepted_at: now,
            },
            synchronize_session=False,
        )
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invite token is invalid or expired")

    existing = db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.organization_id == invite.organization_id,
    ).first()
    if existing:
        existing.role = invite.role
    else:
        db.add(OrganizationMembership(user_id=user.id, organization_id=invite.organization_id, role=invite.role))

    record_audit_log(
        db,
        action="ORG_INVITE_ACCEPTED",
        organization_id=invite.organization_id,
        user_id=user.id,
        user_email=user.email,
        target_type="OrganizationInvite",
        target_id=invite.id,
        details=f"{user.email} accepted invite as {invite.role}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "organization_id": invite.organization_id, "role": invite.role}


@router.delete("/invites/{invite_id}", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def revoke_organization_invite(
    invite_id: str,
    request: Request,
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    invite = db.query(OrganizationInvite).filter(OrganizationInvite.id == invite_id).first()
    if not invite:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invite not found")
    if invite.organization_id != org.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to revoke invites outside your organization")

    invite.status = "revoked"
    record_audit_log(
        db,
        action="ORG_INVITE_REVOKED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="OrganizationInvite",
        target_id=invite.id,
        details=f"Revoked invite for {invite.email}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "invite_id": invite.id}
