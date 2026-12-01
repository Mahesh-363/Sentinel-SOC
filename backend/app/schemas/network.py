from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, ConfigDict
from backend.app.core.datetime_utils import UTCDatetime
from backend.app.schemas.threat_intel import IPInvestigationOut

class NetworkCreate(BaseModel):
    name: str
    cidr: str
    network_type: str = "Corporate LAN"
    is_authorized: bool = True

class NetworkOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    name: str
    cidr: str
    network_type: str
    observation_source: str
    gateway_ip: Optional[str] = None
    gateway_mac: Optional[str] = None
    interface_name: Optional[str] = None
    wifi_ssid: Optional[str] = None
    is_hotspot: bool = False
    is_authorized: bool
    is_demo: bool = False
    created_at: UTCDatetime

class NetworkDeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    network_id: Optional[str] = None
    last_sensor_id: Optional[str] = None
    ip_address: str
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    dhcp_hostname: Optional[str] = None
    dns_name: Optional[str] = None
    gateway_ip: Optional[str] = None
    subnet_cidr: Optional[str] = None
    vendor: Optional[str] = None
    device_type: str = "Unknown"
    device_confidence: int = 30
    classification_basis: Optional[str] = None
    mac_is_randomized: bool = False
    open_ports_json: Optional[str] = None
    discovery_method: str = "ARP"
    is_authorized: bool = False
    is_trusted: bool = False
    trust_status: str = "Unknown"
    notes: Optional[str] = None
    is_online: bool = True
    is_demo: bool = False
    first_seen: UTCDatetime
    last_seen: UTCDatetime


class NetworkDeviceUpdateRequest(BaseModel):
    is_trusted: Optional[bool] = None
    is_authorized: Optional[bool] = None
    notes: Optional[str] = None
    device_type: Optional[str] = None
    trust_status: Optional[Literal["Unknown", "Trusted", "Untrusted", "Ignored"]] = None


class NetworkIntegrationCreate(BaseModel):
    name: str
    integration_type: str  # pfSense, OPNsense, Ubiquiti UniFi, OpenWrt, Generic Router
    endpoint_url: Optional[str] = None
    target_host: Optional[str] = None
    port: Optional[int] = None
    is_enabled: Optional[bool] = True
    config: Optional[Dict[str, Any]] = None

class NetworkIntegrationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    name: str
    integration_type: str
    endpoint_url: Optional[str] = None
    status: str
    is_demo: bool = False
    last_sync_at: Optional[UTCDatetime] = None
    last_error: Optional[str] = None
    created_at: UTCDatetime


class ScanConsentCreate(BaseModel):
    cidr: str
    sensor_id: Optional[str] = None
    purpose: str = "Authorized local network inventory & exposure assessment"
    confirmed_ownership: bool
    rate_limit_hosts_per_sec: int = 15


class ScanConsentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    sensor_id: Optional[str] = None
    network_id: Optional[str] = None
    cidr: str
    consent_text_version: str
    purpose: str
    consented_by_email: Optional[str] = None
    rate_limit_hosts_per_sec: int
    is_active: bool
    revoked_at: Optional[UTCDatetime] = None
    is_demo: bool = False
    created_at: UTCDatetime


class NetworkScanTriggerRequest(BaseModel):
    target_cidr: str
    sensor_id: str
    consent_id: Optional[str] = None
    rate_limit_hosts_per_sec: Optional[int] = None
    scan_ports: bool = True


class NetworkScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    sensor_id: str
    consent_id: Optional[str] = None
    command_id: Optional[str] = None
    target_cidr: str
    scan_mode: str
    status: str
    error_message: Optional[str] = None
    hosts_alive_count: int
    new_devices_count: int
    findings_count: int
    rate_limit_applied: int
    started_at: Optional[UTCDatetime] = None
    completed_at: Optional[UTCDatetime] = None
    is_demo: bool = False
    created_at: UTCDatetime


class DeviceConnectionHistoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_id: str
    scan_run_id: Optional[str] = None
    ip_address: str
    mac_address: Optional[str] = None
    event_type: str
    details_json: Optional[str] = None
    observed_at: UTCDatetime


class SensorInternetContextOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    sensor_id: str
    public_ip: Optional[str] = None
    asn: Optional[str] = None
    isp_org: Optional[str] = None
    approx_country: Optional[str] = None
    approx_region: Optional[str] = None
    approx_city: Optional[str] = None
    geo_disclaimer: Optional[str] = None
    lookup_source: Optional[str] = None
    wifi_ssid: Optional[str] = None
    wifi_bssid_masked: Optional[str] = None
    wifi_security: Optional[str] = None
    wifi_signal_percent: Optional[int] = None
    adapter_name: Optional[str] = None
    gateway_ip: Optional[str] = None
    subnet_cidr: Optional[str] = None
    hotspot_active: bool = False
    limits_note: Optional[str] = None
    observed_at: UTCDatetime
    is_demo: bool = False

class NetworkTopologyNode(BaseModel):
    id: str
    label: str
    node_type: str  # ROUTER, GATEWAY, SUBNET, ASSET, DEVICE
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    is_monitored: bool = False
    is_authorized: bool = True
    status: str = "Online"

class NetworkTopologyLinkOut(BaseModel):
    id: str
    source: str
    target: str
    link_type: str = "OBSERVED"  # OBSERVED or INFERRED
    label: Optional[str] = None

class NetworkTopologyGraphOut(BaseModel):
    nodes: List[NetworkTopologyNode]
    links: List[NetworkTopologyLinkOut]
    total_nodes: int
    total_links: int
    observed_links: int
    inferred_links: int

class NetworkCoverageStatsOut(BaseModel):
    total_subnets: int
    monitored_subnets: int
    subnet_coverage_percent: float
    total_devices: int
    monitored_devices_count: int
    unmonitored_devices_count: int
    device_sensor_coverage_percent: float
    authorized_devices_count: int
    unauthorized_devices_count: int
