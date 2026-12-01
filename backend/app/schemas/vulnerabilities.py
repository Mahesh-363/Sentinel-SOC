"""Phase 4 (M05): Pydantic schemas for Vulnerability Assessment API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field


class VulnerabilitySourceStatusOut(BaseModel):
    source_name: str
    endpoint_url: str
    rate_limit_rule: str
    status: str
    cache_ttl_seconds: int
    record_count: int
    last_sync_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_error: Optional[str] = None
    cache_age_seconds: Optional[int] = None
    is_stale: bool = False


class VulnerabilityScanRunOut(BaseModel):
    id: str
    organization_id: str
    asset_id: Optional[str] = None
    status: str
    scan_mode: str
    cache_age_seconds: Optional[int] = None
    used_stale_cache: bool
    sources_checked: list[str] = Field(default_factory=list)
    coverage: Optional[dict[str, Any]] = None
    software_checked_count: int
    services_checked_count: int
    total_findings: int
    new_findings_count: int
    fixed_findings_count: int
    persisting_findings_count: int
    error_message: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    is_demo: bool
    created_at: datetime


class VulnerabilityScanRequest(BaseModel):
    asset_id: Optional[str] = None
    scan_mode: str = Field(default="ONLINE_AND_CACHE")  # ONLINE_AND_CACHE | OFFLINE_CACHE_ONLY
    refresh_sources: bool = Field(default=True)


class VulnerabilityFindingOut(BaseModel):
    id: str
    organization_id: str
    asset_id: str
    asset_hostname: Optional[str] = None
    scan_run_id: Optional[str] = None
    vuln_key: str
    component_key: str
    cve_id: Optional[str] = None
    finding_type: str
    title: str
    description: str
    cvss_score: Optional[float] = None
    severity: str
    is_kev: bool
    affected_product: str
    affected_vendor: Optional[str] = None
    installed_version: Optional[str] = None
    affected_version_range: Optional[str] = None
    fixed_version: Optional[str] = None
    match_confidence: int
    match_classification: str
    exposure_level: str
    priority_score: float
    priority_rank: str
    data_source: str
    source_retrieved_at: Optional[datetime] = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation_steps: list[dict[str, Any]] = Field(default_factory=list)
    advisory_urls: list[str] = Field(default_factory=list)
    remediation_status: str
    remediation_notes: Optional[str] = None
    is_fixed: bool
    persisting_scans_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    fixed_at: Optional[datetime] = None
    is_demo: bool


class VulnerabilityFindingHistoryOut(BaseModel):
    id: str
    event_type: str
    scan_run_id: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime


class VulnerabilityFindingDetailOut(VulnerabilityFindingOut):
    history: list[VulnerabilityFindingHistoryOut] = Field(default_factory=list)


class VulnerabilityFindingUpdate(BaseModel):
    remediation_status: Optional[str] = None
    remediation_notes: Optional[str] = None


class InstalledSoftwareItemOut(BaseModel):
    id: str
    asset_id: str
    raw_name: str
    raw_publisher: Optional[str] = None
    raw_version: Optional[str] = None
    normalized_vendor: Optional[str] = None
    normalized_product: str
    normalized_version: Optional[str] = None
    product_key: str
    cpe_vendor: Optional[str] = None
    cpe_product: Optional[str] = None
    ecosystem: Optional[str] = None
    is_browser_webapp_shim: bool
    outdated_status: str
    outdated_reason: Optional[str] = None
    latest_known_version: Optional[str] = None
    latest_source: Optional[str] = None
    collected_at: datetime


class AssetVulnerabilityProfileOut(BaseModel):
    asset_id: str
    hostname: str
    os_name: Optional[str] = None
    ip_address: Optional[str] = None
    risk_score: int
    risk_level: str
    active_findings_count: int = 0
    candidates_count: int = 0
    historical_fixed_count: int = 0
    installed_software: list[InstalledSoftwareItemOut] = Field(default_factory=list)
    findings: list[VulnerabilityFindingOut] = Field(default_factory=list)
    candidates: list[VulnerabilityFindingOut] = Field(default_factory=list)
    historical_fixed: list[VulnerabilityFindingOut] = Field(default_factory=list)


class VulnerabilityOverviewOut(BaseModel):
    is_demo: bool
    total_open_findings: int
    kev_count: int
    p1_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    confirmed_count: int
    probable_count: int
    possible_fp_count: int
    outdated_software_count: int
    total_software_count: int
    stale_cache_warning: bool
    cvss_disclaimer: str
    sources: list[VulnerabilitySourceStatusOut] = Field(default_factory=list)
    latest_scan: Optional[VulnerabilityScanRunOut] = None


class SourceSyncRequest(BaseModel):
    sync_kev: bool = True
    sync_installed_software: bool = True
    force_refresh: bool = False
