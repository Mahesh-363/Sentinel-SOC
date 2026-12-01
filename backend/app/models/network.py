import uuid
from datetime import datetime
from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey, Text, Integer, Float, Index
from sqlalchemy.orm import relationship
from backend.app.database import Base

def generate_uuid():
    return str(uuid.uuid4())

class Network(Base):
    __tablename__ = "networks"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    cidr = Column(String(50), nullable=False, index=True)
    network_type = Column(String(50), default="Corporate LAN", nullable=False)  # Corporate LAN, Home Office, Cloud VPC, DMZ
    observation_source = Column(String(100), default="Sensor discovery", nullable=False)
    gateway_ip = Column(String(45), nullable=True)
    gateway_mac = Column(String(50), nullable=True)
    interface_name = Column(String(100), nullable=True)
    wifi_ssid = Column(String(128), nullable=True)
    is_hotspot = Column(Boolean, default=False, nullable=False)
    is_authorized = Column(Boolean, default=True, nullable=False)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    devices = relationship("NetworkDevice", back_populates="network", cascade="all, delete-orphan")

class NetworkDevice(Base):
    __tablename__ = "network_devices"
    __table_args__ = (
        Index("ix_netdev_org_demo_mac", "organization_id", "is_demo", "mac_address"),
        Index("ix_netdev_org_demo_ip", "organization_id", "is_demo", "ip_address"),
    )
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    network_id = Column(String(36), ForeignKey("networks.id", ondelete="SET NULL"), nullable=True, index=True)
    last_sensor_id = Column(String(36), ForeignKey("sensors.id", ondelete="SET NULL"), nullable=True, index=True)
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(50), nullable=True, index=True)
    hostname = Column(String(255), nullable=True)
    dhcp_hostname = Column(String(255), nullable=True)
    dns_name = Column(String(255), nullable=True)
    gateway_ip = Column(String(45), nullable=True)
    subnet_cidr = Column(String(50), nullable=True)
    vendor = Column(String(100), nullable=True)
    device_type = Column(String(50), default="Unknown", nullable=False)  # Phone, Laptop, Desktop, Printer, Smart TV, IoT, Router, Server, Workstation, Unknown
    device_confidence = Column(Integer, default=30, nullable=False)  # 0 to 100
    classification_basis = Column(Text, nullable=True)  # JSON list of signals
    mac_is_randomized = Column(Boolean, default=False, nullable=False)
    open_ports_json = Column(Text, nullable=True)  # JSON list of observed open port dicts
    discovery_method = Column(String(50), default="ARP", nullable=False)  # ARP, PING+ARP, MDNS, SSDP, DHCP, ROUTER_API, SOCKET_OBSERVATION, MANUAL
    is_authorized = Column(Boolean, default=False, nullable=False)
    is_trusted = Column(Boolean, default=False, nullable=False, index=True)
    trust_status = Column(String(32), default="Unknown", nullable=False, index=True)  # Unknown, Trusted, Untrusted, Ignored
    notes = Column(Text, nullable=True)
    is_online = Column(Boolean, default=True, nullable=False)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    network = relationship("Network", back_populates="devices")
    connection_history = relationship("DeviceConnectionHistory", back_populates="device", cascade="all, delete-orphan")

class NetworkIntegration(Base):
    """
    Router, firewall, and gateway appliance integrations (pfSense, OPNsense, UniFi, OpenWrt, etc.)
    """
    __tablename__ = "network_integrations"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    integration_type = Column(String(50), nullable=False)  # pfSense, OPNsense, Ubiquiti UniFi, OpenWrt, Generic Router
    endpoint_url = Column(String(255), nullable=True)
    status = Column(String(50), default="NOT CONFIGURED", nullable=False)  # CONFIGURED, NOT CONFIGURED, CONNECTED, ERROR
    config_json = Column(Text, nullable=True)  # Non-sensitive configuration options
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    last_sync_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class ScanConsent(Base):
    """Explicit operator consent binding an authorized RFC1918 CIDR scope to a tenant and/or sensor."""
    __tablename__ = "scan_consents"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    sensor_id = Column(String(36), ForeignKey("sensors.id", ondelete="SET NULL"), nullable=True, index=True)
    network_id = Column(String(36), ForeignKey("networks.id", ondelete="SET NULL"), nullable=True, index=True)
    cidr = Column(String(50), nullable=False, index=True)
    consent_text_version = Column(String(32), default="v1", nullable=False)
    purpose = Column(Text, nullable=False)
    consented_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    consented_by_email = Column(String(255), nullable=True)
    rate_limit_hosts_per_sec = Column(Integer, default=15, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class NetworkScanRun(Base):
    """Tracks every consented M04/M03 network scan execution tied to consent, sensor, and audit history."""
    __tablename__ = "network_scan_runs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    sensor_id = Column(String(36), ForeignKey("sensors.id", ondelete="CASCADE"), nullable=False, index=True)
    consent_id = Column(String(36), ForeignKey("scan_consents.id", ondelete="SET NULL"), nullable=True, index=True)
    command_id = Column(String(36), nullable=True, index=True)
    requested_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    target_cidr = Column(String(50), nullable=False)
    scan_mode = Column(String(80), default="ARP+PING+MDNS+SSDP+PORTS", nullable=False)
    status = Column(String(32), default="QUEUED", nullable=False, index=True)  # QUEUED, RUNNING, COMPLETED, FAILED, REJECTED
    error_message = Column(Text, nullable=True)
    hosts_alive_count = Column(Integer, default=0, nullable=False)
    new_devices_count = Column(Integer, default=0, nullable=False)
    findings_count = Column(Integer, default=0, nullable=False)
    rate_limit_applied = Column(Integer, default=15, nullable=False)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class DeviceConnectionHistory(Base):
    """Audit/timeline history of observed device online transitions, IP changes, ports, and trust updates."""
    __tablename__ = "device_connection_history"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id = Column(String(36), ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_run_id = Column(String(36), ForeignKey("network_scan_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    ip_address = Column(String(45), nullable=False)
    mac_address = Column(String(50), nullable=True)
    event_type = Column(String(40), nullable=False, index=True)  # FIRST_SEEN, SEEN_ONLINE, IP_CHANGED, PORTS_CHANGED, TRUST_CHANGED
    details_json = Column(Text, nullable=True)
    observed_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)

    device = relationship("NetworkDevice", back_populates="connection_history")


class SensorInternetContext(Base):
    """Sensor-observed public IP, ASN/ISP, approximate geolocation disclaimer, and Wi-Fi/hotspot adapter metadata."""
    __tablename__ = "sensor_internet_context"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    sensor_id = Column(String(36), ForeignKey("sensors.id", ondelete="CASCADE"), nullable=False, index=True)
    public_ip = Column(String(45), nullable=True)
    asn = Column(String(64), nullable=True)
    isp_org = Column(String(255), nullable=True)
    approx_country = Column(String(100), nullable=True)
    approx_region = Column(String(100), nullable=True)
    approx_city = Column(String(100), nullable=True)
    geo_disclaimer = Column(Text, nullable=True)
    lookup_source = Column(String(120), nullable=True)
    wifi_ssid = Column(String(128), nullable=True)
    wifi_bssid_masked = Column(String(64), nullable=True)
    wifi_security = Column(String(64), nullable=True)
    wifi_signal_percent = Column(Integer, nullable=True)
    adapter_name = Column(String(120), nullable=True)
    gateway_ip = Column(String(45), nullable=True)
    subnet_cidr = Column(String(50), nullable=True)
    hotspot_active = Column(Boolean, default=False, nullable=False)
    limits_note = Column(Text, nullable=True)
    observed_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)

class NetworkTopologyLink(Base):
    """
    Graph links between routers, subnets, switches, and endpoints.
    Distinguishes OBSERVED connections from INFERRED topological associations.
    """
    __tablename__ = "network_topology_links"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(String(100), nullable=False, index=True)
    source_label = Column(String(255), nullable=False)
    source_type = Column(String(50), nullable=False)  # ROUTER, GATEWAY, SUBNET, ASSET, DEVICE
    target_id = Column(String(100), nullable=False, index=True)
    target_label = Column(String(255), nullable=False)
    target_type = Column(String(50), nullable=False)
    link_type = Column(String(20), default="OBSERVED", nullable=False)  # OBSERVED or INFERRED
    details_json = Column(Text, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)

class IPAddress(Base):
    """
    Global / Organization cached IP catalog with classification and threat intelligence summary.
    """
    __tablename__ = "ip_addresses"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    ip_address = Column(String(45), unique=True, index=True, nullable=False)
    ip_version = Column(Integer, default=4, nullable=False)  # 4 or 6
    classification = Column(String(50), nullable=False)  # Public, Private, Loopback, Link-local, Reserved, Invalid
    asn = Column(String(100), nullable=True)
    as_org = Column(String(255), nullable=True)
    country = Column(String(100), nullable=True)
    country_code = Column(String(10), nullable=True)
    city = Column(String(100), nullable=True)
    reputation_score = Column(Integer, default=0, nullable=False)  # 0 to 100
    threat_level = Column(String(50), default="Benign", nullable=False)  # Benign, Suspicious, Malicious, Unknown
    is_malicious = Column(Boolean, default=False, nullable=False)
    last_enriched = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

class IPObservation(Base):
    """
    Captured IP connection or observation at authorized points (Public API, Sensor telemetry, or Network probe).
    """
    __tablename__ = "ip_observations"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    ip_address = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer, nullable=True)
    destination_ip = Column(String(45), nullable=True, index=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(20), default="TCP", nullable=False)
    direction = Column(String(20), default="Outbound", nullable=False)  # Inbound, Outbound, Local
    observation_source = Column(String(100), nullable=False)  # Sentinel Public API, Endpoint Sensor, Network Scan
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    metadata_json = Column(Text, nullable=True)

class IPReputation(Base):
    """
    Third-party threat feed report cache for an IP address.
    """
    __tablename__ = "ip_reputations"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    ip_address = Column(String(45), index=True, nullable=False)
    provider = Column(String(50), nullable=False)  # AbuseIPDB, AlienVault OTX, GreyNoise, Spamhaus
    score = Column(Integer, default=0, nullable=False)
    abuse_confidence = Column(Float, default=0.0, nullable=False)
    reports_count = Column(Integer, default=0, nullable=False)
    categories = Column(Text, nullable=True)  # JSON list
    raw_data_json = Column(Text, nullable=True)
    last_checked = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        Index("idx_ip_provider", "ip_address", "provider", unique=True),
    )
