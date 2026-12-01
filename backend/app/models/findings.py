"""Normalized host posture snapshots and security findings models (M02)."""
import uuid
from datetime import datetime
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, String, Text
from backend.app.database import Base


def _gen_uuid() -> str:
    return str(uuid.uuid4())


class HostPostureSnapshot(Base):
    __tablename__ = "host_posture_snapshots"

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    sensor_id = Column(String(36), ForeignKey("sensors.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    os_platform = Column(String(50), nullable=False, default="Windows")
    os_version = Column(String(128), nullable=True)
    is_elevated = Column(Boolean, default=False, nullable=False)
    defender_status_json = Column(Text, nullable=True)
    firewall_profiles_json = Column(Text, nullable=True)
    bitlocker_status_json = Column(Text, nullable=True)
    windows_update_json = Column(Text, nullable=True)
    local_admins_json = Column(Text, nullable=True)
    rdp_status_json = Column(Text, nullable=True)
    smb1_status_json = Column(Text, nullable=True)
    listening_ports_json = Column(Text, nullable=True)
    installed_software_json = Column(Text, nullable=True)
    capabilities_json = Column(Text, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    collected_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    sensor_id = Column(String(36), ForeignKey("sensors.id", ondelete="CASCADE"), nullable=True, index=True)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    category = Column(String(50), default="host_posture", nullable=False, index=True)
    source_check = Column(String(100), nullable=False, index=True)
    finding_fingerprint = Column(String(128), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(32), default="Informational", nullable=False, index=True)
    status = Column(String(32), default="open", nullable=False, index=True)
    evidence = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=False)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    first_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    detected_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
