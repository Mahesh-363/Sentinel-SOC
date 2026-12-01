from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel

class TelemetryEventIn(BaseModel):
    event_type: str  # auth_failure, network_connection, port_scan, process_exec, lan_discovery
    severity: str = "Informational"  # Informational, Low, Medium, High, Critical
    title: str
    description: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = "TCP"
    raw_payload: Optional[Dict[str, Any]] = None
    source_type: Optional[str] = None
    source_channel: Optional[str] = None
    source_record_id: Optional[str] = None
    external_event_id: Optional[str] = None
    source_hostname: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    is_simulated: bool = False
    timestamp: Optional[datetime] = None

class DiscoveredDeviceIn(BaseModel):
    ip_address: str
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    dhcp_hostname: Optional[str] = None
    dns_name: Optional[str] = None
    gateway_ip: Optional[str] = None
    subnet_cidr: Optional[str] = None
    vendor: Optional[str] = None
    device_type: str = "Unknown"
    discovery_method: str = "ARP"
    device_confidence: Optional[int] = None
    classification_basis: Optional[List[str]] = None
    mac_is_randomized: bool = False
    open_ports: Optional[List[Dict[str, Any]]] = None

class TelemetryBatchIn(BaseModel):
    sensor_version: str = "1.0.0"
    events: List[TelemetryEventIn] = []
    discovered_devices: List[DiscoveredDeviceIn] = []
    active_connections_sample: List[Dict[str, Any]] = []
    gateway_ip: Optional[str] = None
    subnet_cidr: Optional[str] = None
    interface_name: Optional[str] = None
    wifi_ssid: Optional[str] = None
    hotspot_active: bool = False
    internet_context: Optional[Dict[str, Any]] = None


class NetworkScanResultIn(BaseModel):
    scan_run_id: Optional[str] = None
    command_id: Optional[str] = None
    consent_id: Optional[str] = None
    target_cidr: str
    scan_mode: str = "ARP+PING+MDNS+SSDP+PORTS"
    status: str = "COMPLETED"
    error_message: Optional[str] = None
    rate_limit_applied: int = 15
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    gateway_ip: Optional[str] = None
    gateway_mac: Optional[str] = None
    interface_name: Optional[str] = None
    wifi_ssid: Optional[str] = None
    hotspot_active: bool = False
    devices: List[DiscoveredDeviceIn] = []
    internet_context: Optional[Dict[str, Any]] = None
    findings: List[Dict[str, Any]] = []

class CommandAcknowledgeIn(BaseModel):
    command_id: str
    action: str
    status: str = "SUCCESS"  # SUCCESS, FAILED, VALIDATED_DRY_RUN
    details: Optional[str] = None
    execution_time_ms: Optional[float] = None

