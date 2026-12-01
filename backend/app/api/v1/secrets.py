"""Encrypted secrets vault and explicit Demo Mode toggle endpoints."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.crypto import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    mask_secret_hint,
    parse_ciphertext_envelope,
    rotate_secret_ciphertext,
)
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.database import get_db
from backend.app.db.demo_data import disable_demo_mode, enable_demo_mode
from backend.app.models.auth import EncryptedSecret, Organization, User

router = APIRouter(tags=["Secrets & Demo Mode"])


class SecretCreateRequest(BaseModel):
    provider: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    secret_value: str = Field(..., min_length=1, max_length=4096)


class SecretMetadataOut(BaseModel):
    id: str
    organization_id: str
    provider: str
    name: str
    key_hint: str
    is_set: bool = True
    created_at: str
    updated_at: str


class DemoModeToggleRequest(BaseModel):
    enabled: bool


@router.get(
    "/secrets",
    response_model=List[SecretMetadataOut],
    dependencies=[Depends(require_role(["Owner", "Admin"]))],
)
def list_encrypted_secrets(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """List saved integration secret metadata without ever returning decrypted secrets."""
    rows = (
        db.query(EncryptedSecret)
        .filter(EncryptedSecret.organization_id == org.id)
        .order_by(EncryptedSecret.provider.asc(), EncryptedSecret.name.asc())
        .all()
    )
    return [
        SecretMetadataOut(
            id=r.id,
            organization_id=r.organization_id,
            provider=r.provider,
            name=r.name,
            key_hint=r.key_hint,
            is_set=True,
            created_at=serialize_utc_datetime(r.created_at),
            updated_at=serialize_utc_datetime(r.updated_at),
        )
        for r in rows
    ]


@router.post(
    "/secrets",
    response_model=SecretMetadataOut,
    dependencies=[Depends(require_role(["Owner", "Admin"]))],
)
def upsert_encrypted_secret(
    payload: SecretCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Encrypt and store an integration credential; plaintext is never stored or returned."""
    clean_provider = payload.provider.strip().lower()
    clean_name = payload.name.strip()
    try:
        ciphertext = encrypt_secret(payload.secret_value.strip())
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))

    hint = mask_secret_hint(payload.secret_value.strip())
    now = datetime.utcnow()
    existing = (
        db.query(EncryptedSecret)
        .filter(EncryptedSecret.organization_id == org.id, EncryptedSecret.name == clean_name)
        .first()
    )
    if existing:
        existing.provider = clean_provider
        existing.encrypted_value = ciphertext
        existing.key_hint = hint
        existing.updated_at = now
        rec = existing
        action = "SECRET_ROTATED"
    else:
        rec = EncryptedSecret(
            organization_id=org.id,
            provider=clean_provider,
            name=clean_name,
            encrypted_value=ciphertext,
            key_hint=hint,
            created_by_user_id=user.id,
            created_at=now,
            updated_at=now,
        )
        db.add(rec)
        db.flush()
        action = "SECRET_CREATED"

    record_audit_log(
        db,
        action=action,
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="EncryptedSecret",
        target_id=rec.id,
        details=f"Stored encrypted secret '{clean_name}' for provider '{clean_provider}' ({hint}).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(rec)

    return SecretMetadataOut(
        id=rec.id,
        organization_id=rec.organization_id,
        provider=rec.provider,
        name=rec.name,
        key_hint=rec.key_hint,
        is_set=True,
        created_at=serialize_utc_datetime(rec.created_at),
        updated_at=serialize_utc_datetime(rec.updated_at),
    )


@router.delete(
    "/secrets/{secret_id}",
    dependencies=[Depends(require_role(["Owner", "Admin"]))],
)
def delete_encrypted_secret(
    secret_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    rec = db.query(EncryptedSecret).filter(EncryptedSecret.id == secret_id).first()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found")
    if rec.organization_id != org.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete another organization's secret")

    name = rec.name
    db.delete(rec)
    record_audit_log(
        db,
        action="SECRET_DELETED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="EncryptedSecret",
        target_id=secret_id,
        details=f"Deleted encrypted secret '{name}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "deleted_id": secret_id}


@router.post(
    "/secrets/{secret_id}/verify",
    dependencies=[Depends(require_role(["Owner", "Admin"]))],
)
def verify_encrypted_secret(
    secret_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Safely verify whether a stored vault secret can be decrypted (never returns plaintext)."""
    rec = db.query(EncryptedSecret).filter(EncryptedSecret.id == secret_id, EncryptedSecret.organization_id == org.id).first()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found")

    key_version, _ = parse_ciphertext_envelope(rec.encrypted_value)
    try:
        decrypt_secret(rec.encrypted_value)
        return {"id": rec.id, "decryptable": True, "key_version": key_version or "legacy"}
    except (SecretDecryptionError, RuntimeError):
        record_audit_log(
            db,
            action="VAULT_SECRET_DECRYPTION_FAILED",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="EncryptedSecret",
            target_id=rec.id,
            details=f"Vault secret '{rec.name}' ({rec.provider}) could not be decrypted with active or fallback keys.",
            ip_address=get_client_ip(request),
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Stored credential could not be decrypted with the active encryption key. Re-enter the secret or provide PREVIOUS_ENCRYPTION_KEYS.",
        )


@router.post(
    "/secrets/rotate-encryption",
    dependencies=[Depends(require_role(["Owner", "Admin"]))],
)
def rotate_org_vault_secrets(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Re-encrypt decryptable organization vault secrets under the active MultiFernet key without touching unreadable rows."""
    rows = db.query(EncryptedSecret).filter(EncryptedSecret.organization_id == org.id).all()
    rotated = 0
    unreadable_ids: List[str] = []
    now = datetime.utcnow()
    for rec in rows:
        try:
            rec.encrypted_value = rotate_secret_ciphertext(rec.encrypted_value)
            rec.updated_at = now
            rotated += 1
        except (SecretDecryptionError, RuntimeError):
            unreadable_ids.append(rec.id)

    if unreadable_ids:
        record_audit_log(
            db,
            action="VAULT_SECRET_DECRYPTION_FAILED",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="Organization",
            target_id=org.id,
            details=f"Vault key rotation skipped {len(unreadable_ids)} unreadable secret(s).",
            ip_address=get_client_ip(request),
        )
    if rotated:
        record_audit_log(
            db,
            action="VAULT_ENCRYPTION_ROTATED",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="Organization",
            target_id=org.id,
            details=f"Rotated {rotated} vault secret(s) to active MultiFernet key.",
            ip_address=get_client_ip(request),
        )
    db.commit()
    return {"status": "completed", "rotated_count": rotated, "unreadable_count": len(unreadable_ids), "unreadable_ids": unreadable_ids}


@router.get("/demo-mode")
def get_demo_mode_status(org: Organization = Depends(get_current_org)):
    """Return whether explicit Demo Mode is currently enabled for the active organization."""
    return {
        "organization_id": org.id,
        "organization_name": org.name,
        "demo_mode": bool(org.demo_mode_enabled),
        "is_demo": bool(org.demo_mode_enabled),
    }


@router.post("/demo-mode", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def set_demo_mode_status(
    payload: DemoModeToggleRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Explicitly enable or disable isolated Demo Mode for the active organization."""
    ip = get_client_ip(request)
    if payload.enabled:
        enable_demo_mode(db, org, user=user, ip_address=ip)
    else:
        disable_demo_mode(db, org, user=user, ip_address=ip)

    return {
        "status": "success",
        "organization_id": org.id,
        "demo_mode": bool(org.demo_mode_enabled),
        "is_demo": bool(org.demo_mode_enabled),
        "message": (
            "Demo Mode enabled with isolated synthetic sample data."
            if org.demo_mode_enabled
            else "Demo Mode disabled and all demo sample records removed."
        ),
    }
