from typing import Optional
from pydantic import BaseModel, ConfigDict, Field
from backend.app.core.datetime_utils import UTCDatetime


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    user_id: Optional[str]
    title: str
    message: str
    severity: str
    notification_type: str
    is_read: bool
    read_at: Optional[UTCDatetime]
    link_url: Optional[str]
    delivery_status: str = "in_app_delivered"
    delivery_error: Optional[str] = None
    created_at: UTCDatetime


class NotificationPreferenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str
    organization_id: str
    min_severity: str
    in_app_enabled: bool
    email_enabled: bool
    recipient_email: Optional[str] = None
    suppression_window_seconds: int = 300


class NotificationPreferenceUpdate(BaseModel):
    min_severity: Optional[str] = None
    in_app_enabled: Optional[bool] = None
    email_enabled: Optional[bool] = None
    recipient_email: Optional[str] = None
    suppression_window_seconds: Optional[int] = Field(default=None, ge=0, le=86400)
