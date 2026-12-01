from typing import Optional, List, Dict, Any
from pydantic import BaseModel, ConfigDict
from backend.app.core.datetime_utils import UTCDatetime

class SecurityEventCreate(BaseModel):
    asset_id: Optional[str] = None
    event_type: str
    severity: str = "Informational"
    title: str
    description: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = "TCP"
    raw_payload: Optional[Dict[str, Any]] = None
    is_simulated: bool = False

class SecurityEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    asset_id: Optional[str]
    sensor_id: Optional[str]
    event_type: str
    severity: str
    title: str
    description: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: Optional[str]
    external_event_id: Optional[str] = None
    source_channel: Optional[str] = None
    source_type: Optional[str] = None
    source_record_id: Optional[str] = None
    dedup_hash: Optional[str] = None
    normalized_event_type: Optional[str] = None
    event_category: Optional[str] = None
    source_hostname: Optional[str] = None
    processing_status: Optional[str] = None
    redacted_fields_json: Optional[str] = None
    raw_payload: Optional[str] = None
    metadata_json: Optional[str] = None
    is_simulated: bool
    timestamp: UTCDatetime
    created_at: UTCDatetime


class SecurityEventSearchResponse(BaseModel):
    items: List[SecurityEventOut]
    total: int
    limit: int
    offset: int
    has_more: bool


class SecurityEventBucketOut(BaseModel):
    name: str
    count: int


class SecurityEventTrendOut(BaseModel):
    bucket: str
    count: int


class SecurityEventSummaryOut(BaseModel):
    total_events: int
    hours: int
    severity_distribution: List[SecurityEventBucketOut]
    source_distribution: List[SecurityEventBucketOut]
    volume_trend: List[SecurityEventTrendOut]

class ThreatIndicatorCreate(BaseModel):
    indicator_type: str  # IPv4, IPv6, Domain, Hash
    indicator_value: str
    threat_type: str
    severity: str = "High"
    source: str = "Sentinel Threat Feed"
    description: Optional[str] = None
    confidence: int = 80

class ThreatIndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    indicator_type: str
    indicator_value: str
    threat_type: str
    severity: str
    source: str
    description: Optional[str]
    confidence: int
    created_at: UTCDatetime
