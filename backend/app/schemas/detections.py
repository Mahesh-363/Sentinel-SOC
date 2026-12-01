from typing import Optional, List, Dict, Any
from pydantic import BaseModel, ConfigDict
from backend.app.core.datetime_utils import UTCDatetime

class DetectionRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: Optional[str] = None
    name: str
    rule_code: str
    description: str
    severity: str
    category: str
    is_enabled: bool
    is_correlation_rule: bool = False
    time_window_seconds: int = 300
    correlation_pattern: Optional[str] = None
    threshold: int = 5
    parameters_json: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    rule_version: int = 1
    rule_source: str = "native"
    is_demo: bool = False
    created_at: UTCDatetime
    updated_at: UTCDatetime


class SigmaImportRequest(BaseModel):
    yaml_content: str
    is_enabled: bool = True

class RuleParametersUpdate(BaseModel):
    threshold: Optional[int] = None
    time_window_seconds: Optional[int] = None
    severity: Optional[str] = None
    is_enabled: Optional[bool] = None

class DetectionResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    rule_id: Optional[str] = None
    rule_name: str
    severity: str
    title: str
    description: str
    evidence_json: str
    confidence: int
    related_asset_id: Optional[str] = None
    related_ip: Optional[str] = None
    is_simulated: bool
    is_demo: bool = False
    status: str
    dedup_key: Optional[str] = None
    hit_count: int = 1
    first_seen: Optional[UTCDatetime] = None
    last_seen: Optional[UTCDatetime] = None
    assigned_to_user_id: Optional[str] = None
    acknowledged_at: Optional[UTCDatetime] = None
    resolved_at: Optional[UTCDatetime] = None
    rule_version: int = 1
    timestamp: UTCDatetime
    created_at: UTCDatetime

class CorrelatedEventGroupOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    rule_code: str
    title: str
    description: str
    severity: str
    confidence: int
    time_window_start: UTCDatetime
    time_window_end: UTCDatetime
    event_ids: List[str] = []
    asset_ids: List[str] = []
    ip_addresses: List[str] = []
    explanation: str
    status: str
    is_demo: bool = False
    created_at: UTCDatetime


class AlertAssignRequest(BaseModel):
    assigned_to_user_id: Optional[str] = None
    notes: Optional[str] = None


class AlertTransitionRequest(BaseModel):
    new_status: str  # NEW, OPEN, ACKNOWLEDGED, INVESTIGATING, SUPPRESSED, FALSE_POSITIVE, RESOLVED
    reason: Optional[str] = None
    notes: Optional[str] = None


class AlertEscalateRequest(BaseModel):
    notes: Optional[str] = None


class AlertTransitionHistoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    detection_result_id: str
    related_incident_id: Optional[str] = None
    changed_by_user_id: Optional[str] = None
    changed_by_email: Optional[str] = None
    previous_state: str
    new_state: str
    reason: Optional[str] = None
    notes: Optional[str] = None
    timestamp: UTCDatetime
