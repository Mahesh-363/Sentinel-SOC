"""Phase 4 (M05) Vulnerability Assessment models: sources, cached advisories, normalized inventory, scans, findings & history."""
import uuid
from datetime import datetime
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from backend.app.database import Base


def _gen_uuid() -> str:
    return str(uuid.uuid4())


class VulnerabilitySourceMetadata(Base):
    """Global source cache state & rate-limit tracking for OSV, NVD 2.0, and CISA KEV."""

    __tablename__ = "vulnerability_source_metadata"

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    source_name = Column(String(40), unique=True, nullable=False, index=True)  # OSV | NVD | CISA_KEV
    endpoint_url = Column(String(255), nullable=False)
    rate_limit_rule = Column(String(255), nullable=False)
    status = Column(String(32), default="UNINITIALIZED", nullable=False)  # READY | STALE | ERROR | UNINITIALIZED
    cache_ttl_seconds = Column(Integer, default=21600, nullable=False)  # 6 hours default
    record_count = Column(Integer, default=0, nullable=False)
    etag = Column(String(255), nullable=True)
    last_modified_header = Column(String(255), nullable=True)
    last_sync_at = Column(DateTime, nullable=True)
    last_success_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class VulnerabilityRecord(Base):
    """Locally cached normalized vulnerability advisory from free sources (OSV, NVD, CISA KEV)."""

    __tablename__ = "vulnerability_records"

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    vuln_id = Column(String(64), unique=True, nullable=False, index=True)  # Canonical CVE-YYYY-NNNN or GHSA/PYSEC ID
    cve_id = Column(String(40), nullable=True, index=True)
    source_primary = Column(String(40), nullable=False, index=True)  # OSV | NVD | CISA_KEV
    sources_json = Column(Text, nullable=False, default="[]")  # Attribution list + timestamps
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(128), nullable=True)
    severity = Column(String(32), default="Medium", nullable=False, index=True)  # Critical | High | Medium | Low | Informational
    is_kev = Column(Boolean, default=False, nullable=False, index=True)
    kev_date_added = Column(String(32), nullable=True)
    kev_due_date = Column(String(32), nullable=True)
    kev_required_action = Column(Text, nullable=True)
    affected_ranges_json = Column(Text, nullable=False, default="[]")
    fixed_versions_json = Column(Text, nullable=False, default="[]")
    advisory_urls_json = Column(Text, nullable=False, default="[]")
    remediation_summary = Column(Text, nullable=True)
    published_at = Column(DateTime, nullable=True)
    last_modified_at = Column(DateTime, nullable=True)
    fetched_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class InstalledSoftwareItem(Base):
    """Normalized per-asset software inventory extracted strictly from M02 HostPostureSnapshot."""

    __tablename__ = "installed_software_items"

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    sensor_id = Column(String(36), ForeignKey("sensors.id", ondelete="SET NULL"), nullable=True, index=True)
    snapshot_id = Column(String(36), ForeignKey("host_posture_snapshots.id", ondelete="SET NULL"), nullable=True)
    raw_name = Column(String(255), nullable=False)
    raw_publisher = Column(String(255), nullable=True)
    raw_version = Column(String(128), nullable=True)
    normalized_vendor = Column(String(128), nullable=True, index=True)
    normalized_product = Column(String(128), nullable=False, index=True)
    normalized_version = Column(String(128), nullable=True)
    product_key = Column(String(160), nullable=False, index=True)
    cpe_vendor = Column(String(128), nullable=True)
    cpe_product = Column(String(128), nullable=True)
    ecosystem = Column(String(64), nullable=True)
    is_browser_webapp_shim = Column(Boolean, default=False, nullable=False)
    install_date = Column(String(32), nullable=True)
    outdated_status = Column(String(48), default="UNKNOWN_NO_RELIABLE_SOURCE", nullable=False)
    outdated_reason = Column(Text, nullable=True)
    latest_known_version = Column(String(128), nullable=True)
    latest_source = Column(String(64), nullable=True)
    latest_source_date = Column(DateTime, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    collected_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class VulnerabilityScanRun(Base):
    """Audit trail and delta metrics for user-initiated M05 vulnerability assessments."""

    __tablename__ = "vulnerability_scan_runs"

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    requested_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(32), default="QUEUED", nullable=False, index=True)  # QUEUED | RUNNING | COMPLETED | CANCELLED | FAILED
    scan_mode = Column(String(40), default="ONLINE_AND_CACHE", nullable=False)  # ONLINE_AND_CACHE | OFFLINE_CACHE_ONLY
    cache_age_seconds = Column(Integer, nullable=True)
    used_stale_cache = Column(Boolean, default=False, nullable=False)
    sources_checked_json = Column(Text, default="[]", nullable=False)
    coverage_json = Column(Text, nullable=True)
    software_checked_count = Column(Integer, default=0, nullable=False)
    services_checked_count = Column(Integer, default=0, nullable=False)
    total_findings = Column(Integer, default=0, nullable=False)
    new_findings_count = Column(Integer, default=0, nullable=False)
    fixed_findings_count = Column(Integer, default=0, nullable=False)
    persisting_findings_count = Column(Integer, default=0, nullable=False)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class VulnerabilityFinding(Base):
    """Prioritized M05 vulnerability finding with confidence classification, exposure & remediation tracking."""

    __tablename__ = "vulnerability_findings"
    __table_args__ = (
        Index("ix_vuln_finding_dedupe", "organization_id", "asset_id", "vuln_key", "component_key", "is_demo"),
    )

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    linked_finding_id = Column(String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True)
    scan_run_id = Column(String(36), ForeignKey("vulnerability_scan_runs.id", ondelete="SET NULL"), nullable=True)
    vuln_key = Column(String(128), nullable=False, index=True)  # CVE-2024-... or CONFIG-...
    component_key = Column(String(160), nullable=False, index=True)  # normalized product/service key
    cve_id = Column(String(40), nullable=True, index=True)
    finding_type = Column(String(40), default="SOFTWARE_CVE", nullable=False)  # SOFTWARE_CVE | OUTDATED_SOFTWARE | SERVICE_EXPOSURE_CONFIG
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    cvss_score = Column(Float, nullable=True)
    severity = Column(String(32), default="Medium", nullable=False, index=True)
    is_kev = Column(Boolean, default=False, nullable=False, index=True)
    affected_product = Column(String(160), nullable=False)
    affected_vendor = Column(String(128), nullable=True)
    installed_version = Column(String(128), nullable=True)
    affected_version_range = Column(String(255), nullable=True)
    fixed_version = Column(String(128), nullable=True)
    match_confidence = Column(Integer, default=50, nullable=False)
    match_classification = Column(String(40), default="PROBABLE", nullable=False, index=True)  # CONFIRMED | PROBABLE | POSSIBLE_FALSE_POSITIVE | INSUFFICIENT_EVIDENCE
    exposure_level = Column(String(40), default="NOT_NETWORK_FACING", nullable=False)  # HOST_EXTERNAL | LAN_EXPOSED | LOCAL_ONLY | NOT_NETWORK_FACING
    priority_score = Column(Float, default=0.0, nullable=False, index=True)
    priority_rank = Column(String(16), default="P3", nullable=False)  # P1 | P2 | P3 | P4
    data_source = Column(String(100), nullable=False)
    source_retrieved_at = Column(DateTime, nullable=True)
    evidence_json = Column(Text, nullable=False, default="{}")
    remediation_steps_json = Column(Text, nullable=False, default="[]")
    advisory_urls_json = Column(Text, nullable=False, default="[]")
    remediation_status = Column(String(32), default="Open", nullable=False, index=True)  # Open | In Progress | Mitigated | Fixed | Accepted Risk | False Positive
    remediation_notes = Column(Text, nullable=True)
    is_fixed = Column(Boolean, default=False, nullable=False, index=True)
    persisting_scans_count = Column(Integer, default=1, nullable=False)
    first_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    fixed_at = Column(DateTime, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class VulnerabilityFindingHistory(Base):
    """Append-only status & scan transition history for M05 vulnerability findings."""

    __tablename__ = "vulnerability_finding_history"

    id = Column(String(36), primary_key=True, default=_gen_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    vuln_finding_id = Column(String(36), ForeignKey("vulnerability_findings.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_run_id = Column(String(36), ForeignKey("vulnerability_scan_runs.id", ondelete="SET NULL"), nullable=True)
    event_type = Column(String(32), nullable=False)  # NEW | PERSISTING | FIXED | REOPENED | STATUS_CHANGED
    details_json = Column(Text, nullable=True)
    recorded_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
