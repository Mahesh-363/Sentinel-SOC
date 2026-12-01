"""Organizations, member invitations, and tenant workspace management."""
import re
import secrets
from datetime import datetime, timedelta
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.core.detection_engine import seed_default_detection_rules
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
    invite = db.query(OrganizationInvite).filter(
        OrganizationInvite.token_hash == hash_token(payload.token.strip())
    ).first()
    if not invite or invite.status != "pending" or invite.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invite token is invalid or expired")
    if invite.email.lower() != user.email.lower():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This invite belongs to a different email address")

    existing = db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.organization_id == invite.organization_id,
    ).first()
    if existing:
        existing.role = invite.role
    else:
        db.add(OrganizationMembership(user_id=user.id, organization_id=invite.organization_id, role=invite.role))

    invite.status = "accepted"
    invite.accepted_at = now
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
