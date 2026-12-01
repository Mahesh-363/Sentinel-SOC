from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, ConfigDict
from backend.app.core.datetime_utils import UTCDatetime

class AssetCreate(BaseModel):
    hostname: str
    os_family: str  # Windows, Linux, MacOS, NetworkOS, AWS
    os_version: Optional[str] = None
    asset_type: str = "Endpoint"  # Endpoint, Server, Network Device, Router, AWS EC2
    private_ips: Optional[List[str]] = None
    mac_addresses: Optional[List[str]] = None
    public_ip: Optional[str] = None

class AssetUpdate(BaseModel):
    hostname: Optional[str] = None
    health_status: Optional[str] = None
    risk_level: Optional[str] = None

class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    hostname: str
    os_family: str
    os_version: Optional[str]
    asset_type: str
    private_ips: Optional[str]
    mac_addresses: Optional[str]
    public_ip: Optional[str]
    health_status: str
    risk_level: str
    risk_score: int = 0
    last_seen: UTCDatetime
    created_at: UTCDatetime

class SensorGenerateTokenRequest(BaseModel):
    name: str
    os_type: str  # Windows, Linux, macOS
    asset_id: Optional[str] = None
    ttl_minutes: Optional[int] = None
    permissions: Optional[Dict[str, Any]] = None
    scan_scope: Optional[Dict[str, Any]] = None

class SensorEnrollRequest(BaseModel):
    enrollment_token: str
    hostname: str
    os_type: str
    os_version: Optional[str] = None
    sensor_version: Optional[str] = "2.0.0"
    capabilities: Dict[str, str] = {}

class SensorEnrollResponse(BaseModel):
    sensor_id: str
    asset_id: str
    api_key: str
    status: str
    message: str
    permissions: Dict[str, Any] = {}
    scan_scope: Dict[str, Any] = {}

class SensorHeartbeatIn(BaseModel):
    sensor_version: Optional[str] = None
    os_version: Optional[str] = None
    cpu_percent: Optional[float] = None
    memory_percent: Optional[float] = None
    disk_percent: Optional[float] = None
    active_connections_count: int = 0
    capabilities: Optional[Dict[str, str]] = None
    metadata: Optional[Dict[str, Any]] = None

class SensorConfigUpdateRequest(BaseModel):
    permissions: Optional[Dict[str, Any]] = None
    scan_scope: Optional[Dict[str, Any]] = None

class SensorUpdateQueueRequest(BaseModel):
    target_version: Optional[str] = None


class SensorMonitoringStateIn(BaseModel):
    status: Literal["Running", "Stopped", "Error"]
    detail: Optional[str] = None
    sensor_version: Optional[str] = None


class SensorControlGrantRequest(BaseModel):
    action: Literal["status", "start", "stop"]


class SensorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    asset_id: Optional[str]
    name: str
    os_type: str
    version: str
    desired_version: Optional[str] = None
    status: str
    capabilities: Optional[str]
    permissions_json: Optional[str] = None
    scan_scope_json: Optional[str] = None
    error_message: Optional[str]
    last_heartbeat: Optional[UTCDatetime]
    last_telemetry_at: Optional[UTCDatetime] = None
    monitoring_status: str = "Stopped"
    monitoring_status_detail: Optional[str] = None
    monitoring_status_updated_at: Optional[UTCDatetime] = None
    revoked_at: Optional[UTCDatetime] = None
    created_at: UTCDatetime
    enrollment_token: Optional[str] = None
    token_expires_at: Optional[UTCDatetime] = None
