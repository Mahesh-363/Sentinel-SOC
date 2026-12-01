"""Pydantic schemas for normalized host posture snapshots and findings (M02)."""
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field
from backend.app.core.datetime_utils import UTCDatetime


class PostureFindingIn(BaseModel):
    id: str = Field(..., min_length=3, max_length=128)
    severity: str = "Informational"
    status: str = "open"  # open | pass | requires_admin
    evidence: str
    source_check: str
    timestamp: Optional[datetime] = None
    recommendation: str
    title: str


class HostPostureReportIn(BaseModel):
    sensor_version: str = "2.0.0"
    os_platform: str = "Windows"
    os_version: Optional[str] = None
    is_elevated: bool = False
    collected_at: Optional[datetime] = None
    private_ips: List[str] = []
    mac_addresses: List[str] = []
    defender: Optional[Dict[str, Any]] = None
    firewall: Optional[Dict[str, Any]] = None
    bitlocker: Optional[Dict[str, Any]] = None
    windows_update: Optional[Dict[str, Any]] = None
    local_admins: Optional[Dict[str, Any]] = None
    rdp: Optional[Dict[str, Any]] = None
    smb1: Optional[Dict[str, Any]] = None
    listening_ports: List[Dict[str, Any]] = []
    installed_software: List[Dict[str, Any]] = []
    capabilities: Dict[str, str] = {}
    findings: List[PostureFindingIn] = []


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    sensor_id: Optional[str] = None
    asset_id: Optional[str] = None
    category: str
    source_check: str
    finding_fingerprint: str
    title: str
    severity: str
    status: str
    evidence: str
    recommendation: str
    is_demo: bool = False
    first_seen_at: UTCDatetime
    detected_at: UTCDatetime
    resolved_at: Optional[UTCDatetime] = None


class HostPostureSnapshotOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    sensor_id: str
    asset_id: Optional[str] = None
    os_platform: str
    os_version: Optional[str] = None
    is_elevated: bool
    defender_status_json: Optional[str] = None
    firewall_profiles_json: Optional[str] = None
    bitlocker_status_json: Optional[str] = None
    windows_update_json: Optional[str] = None
    local_admins_json: Optional[str] = None
    rdp_status_json: Optional[str] = None
    smb1_status_json: Optional[str] = None
    listening_ports_json: Optional[str] = None
    installed_software_json: Optional[str] = None
    capabilities_json: Optional[str] = None
    is_demo: bool = False
    collected_at: UTCDatetime


class SensorPostureDetailOut(BaseModel):
    sensor_id: str
    asset_id: Optional[str] = None
    snapshot: Optional[HostPostureSnapshotOut] = None
    findings: List[FindingOut] = []
