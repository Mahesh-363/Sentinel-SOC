"""Pydantic schemas for authentication, sessions, MFA, organizations, and audit logs."""
from typing import Optional, List
from pydantic import BaseModel, EmailStr, ConfigDict, Field
from backend.app.core.datetime_utils import UTCDatetime


class UserRegister(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    organization_name: Optional[str] = "Primary Security Operations"
    account_type: str = "organization"  # "individual" | "organization"
    invite_token: Optional[str] = None


class UserLogin(BaseModel):
    email: EmailStr
    password: str
    mfa_code: Optional[str] = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: str
    email: str
    full_name: str
    account_type: str = "organization"
    is_platform_admin: bool = False
    must_change_password: bool = False
    mfa_enabled: bool = False
    mfa_required: bool = False
    mfa_challenge_token: Optional[str] = None
    session_id: Optional[str] = None
    organizations: List[dict]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    full_name: str
    account_type: str = "organization"
    is_active: bool
    is_platform_admin: bool
    must_change_password: bool = False
    mfa_enabled: bool = False
    backup_codes_remaining: int = 0
    created_at: UTCDatetime


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class PasswordChangeResponse(BaseModel):
    status: str = "success"
    message: str = "Password changed successfully"
    must_change_password: bool = False
    access_token: str


class OrganizationCreate(BaseModel):
    name: str
    account_type: str = "organization"


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    slug: str
    account_type: str = "organization"
    demo_mode_enabled: bool = False
    retention_days_events: int = 90
    retention_days_audit: int = 365
    retention_days_notifications: int = 90
    is_active: bool
    created_at: UTCDatetime


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: Optional[str] = None
    user_id: Optional[str] = None
    user_email: Optional[str] = None
    action: str
    target_type: str
    target_id: Optional[str] = None
    details: Optional[str] = None
    ip_address: Optional[str] = None
    created_at: UTCDatetime


class MembershipOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str
    organization_id: str
    organization_name: str
    role: str


class SessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    is_revoked: bool
    expires_at: UTCDatetime
    created_at: UTCDatetime


class MFASetupRequest(BaseModel):
    password: Optional[str] = None
    code: Optional[str] = None


class MFASetupOut(BaseModel):
    secret: str
    otpauth_uri: str
    expires_at: Optional[UTCDatetime] = None
    expires_in_seconds: int = 600


class MFAVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=16)


class MFADisableRequest(BaseModel):
    password: str
    code: Optional[str] = None


class BackupCodesRegenerateRequest(BaseModel):
    password: str
    code: str = Field(..., min_length=6, max_length=16)


class MFALoginVerifyRequest(BaseModel):
    challenge_token: str
    code: str = Field(..., min_length=6, max_length=16)


class RecoveryRequestIn(BaseModel):
    email: EmailStr


class RecoveryConfirmIn(BaseModel):
    token: str = Field(..., min_length=10)
    new_password: str = Field(..., min_length=12)
