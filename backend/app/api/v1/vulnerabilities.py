"""Phase 4 (M05): Vulnerability Assessment API endpoints."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app.core.dependencies import get_current_org, require_role
from backend.app.core.pagination import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, set_pagination_headers
from backend.app.core.risk_engine import calculate_asset_risk_score
from backend.app.core.vuln_cache_service import get_source_status_summary, sync_vulnerability_sources
from backend.app.core.vuln_prioritizer import CVSS_DISCLAIMER
from backend.app.core.vuln_service import (
    VALID_REMEDIATION_STATUSES,
    _sync_linked_platform_finding,
    run_vulnerability_scan,
)
from backend.app.database import get_db
from backend.app.models.assets import Asset
from backend.app.models.auth import AuditLog, Organization, User
from backend.app.models.vulnerabilities import (
    InstalledSoftwareItem,
    VulnerabilityFinding,
    VulnerabilityFindingHistory,
    VulnerabilityScanRun,
)
from backend.app.schemas.vulnerabilities import (
    AssetVulnerabilityProfileOut,
    InstalledSoftwareItemOut,
    SourceSyncRequest,
    VulnerabilityFindingDetailOut,
    VulnerabilityFindingHistoryOut,
    VulnerabilityFindingOut,
    VulnerabilityFindingUpdate,
    VulnerabilityOverviewOut,
    VulnerabilityScanRequest,
    VulnerabilityScanRunOut,
    VulnerabilitySourceStatusOut,
)

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])


def _safe_json(raw: Optional[str], default):
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _serialize_scan(run: VulnerabilityScanRun) -> VulnerabilityScanRunOut:
    return VulnerabilityScanRunOut(
        id=run.id,
        organization_id=run.organization_id,
        asset_id=run.asset_id,
        status=run.status,
        scan_mode=run.scan_mode,
        cache_age_seconds=run.cache_age_seconds,
        used_stale_cache=bool(run.used_stale_cache),
        sources_checked=_safe_json(run.sources_checked_json, []),
        coverage=_safe_json(getattr(run, "coverage_json", None), None),
        software_checked_count=run.software_checked_count,
        services_checked_count=run.services_checked_count,
        total_findings=run.total_findings,
        new_findings_count=run.new_findings_count,
        fixed_findings_count=run.fixed_findings_count,
        persisting_findings_count=run.persisting_findings_count,
        error_message=run.error_message,
        started_at=run.started_at,
        completed_at=run.completed_at,
        is_demo=bool(run.is_demo),
        created_at=run.created_at,
    )


def _normalize_remediation_steps(raw_steps: Any, fallback_source: str) -> list[dict]:
    if not isinstance(raw_steps, list):
        return []
    out: list[dict] = []
    for idx, item in enumerate(raw_steps, start=1):
        if isinstance(item, dict):
            out.append(item)
        elif isinstance(item, str) and item.strip():
            out.append({
                "step": idx,
                "action": item.strip(),
                "source": fallback_source,
                "disruptive_warning": False,
                "advisory_url": None,
            })
    return out


def _serialize_finding(vf: VulnerabilityFinding, asset_hostname: Optional[str] = None) -> VulnerabilityFindingOut:
    raw_steps = _safe_json(vf.remediation_steps_json, [])
    return VulnerabilityFindingOut(
        id=vf.id,
        organization_id=vf.organization_id,
        asset_id=vf.asset_id,
        asset_hostname=asset_hostname,
        scan_run_id=vf.scan_run_id,
        vuln_key=vf.vuln_key,
        component_key=vf.component_key,
        cve_id=vf.cve_id,
        finding_type=vf.finding_type,
        title=vf.title,
        description=vf.description,
        cvss_score=vf.cvss_score,
        severity=vf.severity,
        is_kev=bool(vf.is_kev),
        affected_product=vf.affected_product,
        affected_vendor=vf.affected_vendor,
        installed_version=vf.installed_version,
        affected_version_range=vf.affected_version_range,
        fixed_version=vf.fixed_version,
        match_confidence=vf.match_confidence,
        match_classification=vf.match_classification,
        exposure_level=vf.exposure_level,
        priority_score=vf.priority_score,
        priority_rank=vf.priority_rank,
        data_source=vf.data_source,
        source_retrieved_at=vf.source_retrieved_at,
        evidence=_safe_json(vf.evidence_json, {}),
        remediation_steps=_normalize_remediation_steps(raw_steps, vf.data_source),
        advisory_urls=[str(u) for u in _safe_json(vf.advisory_urls_json, [])],
        remediation_status=vf.remediation_status,
        remediation_notes=vf.remediation_notes,
        is_fixed=bool(vf.is_fixed),
        persisting_scans_count=vf.persisting_scans_count,
        first_seen_at=vf.first_seen_at,
        last_seen_at=vf.last_seen_at,
        fixed_at=vf.fixed_at,
        is_demo=bool(vf.is_demo),
    )


@router.get("/overview", response_model=VulnerabilityOverviewOut)
def get_vulnerability_overview(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    is_demo = bool(org.demo_mode_enabled)
    all_open_findings = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.is_demo == is_demo,
            VulnerabilityFinding.is_fixed == False,
            VulnerabilityFinding.remediation_status.in_(["Open", "In Progress"]),
        )
        .all()
    )
    open_findings = [f for f in all_open_findings if f.match_classification in {"CONFIRMED", "PROBABLE"}]
    possible_fp_count = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.is_demo == is_demo,
            VulnerabilityFinding.is_fixed == False,
            VulnerabilityFinding.match_classification == "POSSIBLE_FALSE_POSITIVE",
        )
        .count()
    )
    sw_items = (
        db.query(InstalledSoftwareItem)
        .filter(
            InstalledSoftwareItem.organization_id == org.id,
            InstalledSoftwareItem.is_demo == is_demo,
        )
        .all()
    )
    latest_scan = (
        db.query(VulnerabilityScanRun)
        .filter(
            VulnerabilityScanRun.organization_id == org.id,
            VulnerabilityScanRun.is_demo == is_demo,
        )
        .order_by(VulnerabilityScanRun.created_at.desc())
        .first()
    )
    src_summary = get_source_status_summary(db)
    sources_raw = src_summary.get("sources", [])
    stale_warning = bool(src_summary.get("any_stale", False))

    return VulnerabilityOverviewOut(
        is_demo=is_demo,
        total_open_findings=len(open_findings),
        kev_count=sum(1 for f in open_findings if f.is_kev),
        p1_count=sum(1 for f in open_findings if f.priority_rank == "P1"),
        critical_count=sum(1 for f in open_findings if f.severity == "Critical"),
        high_count=sum(1 for f in open_findings if f.severity == "High"),
        medium_count=sum(1 for f in open_findings if f.severity == "Medium"),
        low_count=sum(1 for f in open_findings if f.severity in {"Low", "Informational"}),
        confirmed_count=sum(1 for f in open_findings if f.match_classification == "CONFIRMED"),
        probable_count=sum(1 for f in open_findings if f.match_classification == "PROBABLE"),
        possible_fp_count=possible_fp_count,
        outdated_software_count=sum(1 for s in sw_items if s.outdated_status == "OUTDATED"),
        total_software_count=len(sw_items),
        stale_cache_warning=stale_warning,
        cvss_disclaimer=CVSS_DISCLAIMER,
        sources=[VulnerabilitySourceStatusOut(**s) for s in sources_raw],
        latest_scan=_serialize_scan(latest_scan) if latest_scan else None,
    )


@router.get("/findings", response_model=list[VulnerabilityFindingOut])
def list_vulnerability_findings(
    response: Response,
    asset_id: Optional[str] = None,
    severity: Optional[str] = None,
    is_kev: Optional[bool] = None,
    match_classification: Optional[str] = None,
    remediation_status: Optional[str] = None,
    finding_type: Optional[str] = None,
    include_fixed: bool = False,
    include_candidates: bool = False,
    q: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    is_demo = bool(org.demo_mode_enabled)
    query = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.organization_id == org.id,
        VulnerabilityFinding.is_demo == is_demo,
    )
    if not include_fixed:
        query = query.filter(VulnerabilityFinding.is_fixed == False)
    if not include_candidates and not match_classification:
        query = query.filter(VulnerabilityFinding.match_classification.in_(["CONFIRMED", "PROBABLE"]))
    if asset_id:
        query = query.filter(VulnerabilityFinding.asset_id == asset_id)
    if severity:
        query = query.filter(VulnerabilityFinding.severity == severity)
    if is_kev is not None:
        query = query.filter(VulnerabilityFinding.is_kev == is_kev)
    if match_classification:
        query = query.filter(VulnerabilityFinding.match_classification == match_classification)
    if remediation_status:
        query = query.filter(VulnerabilityFinding.remediation_status == remediation_status)
    if finding_type:
        query = query.filter(VulnerabilityFinding.finding_type == finding_type)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                VulnerabilityFinding.vuln_key.ilike(like),
                VulnerabilityFinding.title.ilike(like),
                VulnerabilityFinding.affected_product.ilike(like),
                VulnerabilityFinding.cve_id.ilike(like),
            )
        )

    total = query.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    rows = (
        query.order_by(
            VulnerabilityFinding.priority_score.desc(),
            VulnerabilityFinding.last_seen_at.desc(),
            VulnerabilityFinding.id.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )

    asset_ids = {r.asset_id for r in rows}
    host_map = {}
    if asset_ids:
        for a in db.query(Asset).filter(Asset.id.in_(asset_ids)).all():
            host_map[a.id] = a.hostname

    return [_serialize_finding(r, host_map.get(r.asset_id)) for r in rows]


@router.get("/findings/{finding_id}", response_model=VulnerabilityFindingDetailOut)
def get_vulnerability_finding_detail(
    finding_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    is_demo = bool(org.demo_mode_enabled)
    vf = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.id == finding_id,
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.is_demo == is_demo,
        )
        .first()
    )
    if not vf:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability finding not found")

    asset = db.query(Asset).filter(Asset.id == vf.asset_id).first()
    history_rows = (
        db.query(VulnerabilityFindingHistory)
        .filter(
            VulnerabilityFindingHistory.vuln_finding_id == vf.id,
            VulnerabilityFindingHistory.organization_id == org.id,
        )
        .order_by(VulnerabilityFindingHistory.recorded_at.desc())
        .all()
    )
    base = _serialize_finding(vf, asset.hostname if asset else None)
    return VulnerabilityFindingDetailOut(
        **base.model_dump(),
        history=[
            VulnerabilityFindingHistoryOut(
                id=h.id,
                event_type=h.event_type,
                scan_run_id=h.scan_run_id,
                details=_safe_json(h.details_json, {}),
                recorded_at=h.recorded_at,
            )
            for h in history_rows
        ],
    )


@router.patch("/findings/{finding_id}", response_model=VulnerabilityFindingOut)
def update_vulnerability_finding(
    finding_id: str,
    payload: VulnerabilityFindingUpdate,
    org: Organization = Depends(get_current_org),
    user: User = Depends(require_role(["Owner", "Admin", "Analyst"])),
    db: Session = Depends(get_db),
):
    is_demo = bool(org.demo_mode_enabled)
    vf = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.id == finding_id,
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.is_demo == is_demo,
        )
        .first()
    )
    if not vf:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability finding not found")

    prev_status = vf.remediation_status
    if payload.remediation_status is not None:
        if payload.remediation_status not in VALID_REMEDIATION_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid remediation_status. Allowed: {sorted(VALID_REMEDIATION_STATUSES)}",
            )
        vf.remediation_status = payload.remediation_status
        if payload.remediation_status == "Fixed":
            vf.is_fixed = True
            vf.fixed_at = vf.fixed_at or datetime.utcnow()
        elif payload.remediation_status in {"Open", "In Progress"}:
            vf.is_fixed = False
            vf.fixed_at = None

    if payload.remediation_notes is not None:
        vf.remediation_notes = payload.remediation_notes.strip()[:2000]

    db.add(
        VulnerabilityFindingHistory(
            organization_id=org.id,
            vuln_finding_id=vf.id,
            scan_run_id=vf.scan_run_id,
            event_type="STATUS_CHANGED",
            details_json=json.dumps({
                "from": prev_status,
                "to": vf.remediation_status,
                "updated_by": user.email,
            }),
            recorded_at=datetime.utcnow(),
            is_demo=is_demo,
        )
    )
    asset = db.query(Asset).filter(Asset.id == vf.asset_id).first()
    if asset:
        _sync_linked_platform_finding(db, org=org, asset=asset, vuln_finding=vf, is_demo=is_demo)

    db.add(
        AuditLog(
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            action="VULNERABILITY_STATUS_UPDATED",
            target_type="vulnerability_finding",
            target_id=vf.id,
            details=json.dumps({"vuln_key": vf.vuln_key, "from": prev_status, "to": vf.remediation_status}),
        )
    )
    db.commit()
    db.refresh(vf)
    return _serialize_finding(vf, asset.hostname if asset else None)


@router.get("/assets/{asset_id}", response_model=AssetVulnerabilityProfileOut)
def get_asset_vulnerability_profile(
    asset_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    is_demo = bool(org.demo_mode_enabled)
    asset = (
        db.query(Asset)
        .filter(
            Asset.id == asset_id,
            Asset.organization_id == org.id,
            Asset.is_demo == is_demo,
        )
        .first()
    )
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    sw_items = (
        db.query(InstalledSoftwareItem)
        .filter(
            InstalledSoftwareItem.organization_id == org.id,
            InstalledSoftwareItem.asset_id == asset.id,
            InstalledSoftwareItem.is_demo == is_demo,
        )
        .order_by(InstalledSoftwareItem.normalized_product.asc())
        .all()
    )
    all_findings = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.asset_id == asset.id,
            VulnerabilityFinding.is_demo == is_demo,
        )
        .order_by(VulnerabilityFinding.priority_score.desc())
        .all()
    )
    active_actionable = [
        f for f in all_findings
        if not f.is_fixed and f.match_classification in {"CONFIRMED", "PROBABLE"} and f.remediation_status in {"Open", "In Progress"}
    ]
    candidates = [
        f for f in all_findings
        if not f.is_fixed and f not in active_actionable
    ]
    historical_fixed = [f for f in all_findings if f.is_fixed]

    score, level, _ = calculate_asset_risk_score(db, asset)
    raw_ips = _safe_json(asset.private_ips, [])
    first_ip = raw_ips[0] if isinstance(raw_ips, list) and raw_ips else (asset.private_ips or asset.public_ip)
    return AssetVulnerabilityProfileOut(
        asset_id=asset.id,
        hostname=asset.hostname,
        os_name=f"{asset.os_family} {asset.os_version or ''}".strip(),
        ip_address=str(first_ip) if first_ip else None,
        risk_score=score,
        risk_level=level,
        active_findings_count=len(active_actionable),
        candidates_count=len(candidates),
        historical_fixed_count=len(historical_fixed),
        installed_software=[
            InstalledSoftwareItemOut(
                id=s.id,
                asset_id=s.asset_id,
                raw_name=s.raw_name,
                raw_publisher=s.raw_publisher,
                raw_version=s.raw_version,
                normalized_vendor=s.normalized_vendor,
                normalized_product=s.normalized_product,
                normalized_version=s.normalized_version,
                product_key=s.product_key,
                cpe_vendor=s.cpe_vendor,
                cpe_product=s.cpe_product,
                ecosystem=s.ecosystem,
                is_browser_webapp_shim=bool(s.is_browser_webapp_shim),
                outdated_status=s.outdated_status,
                outdated_reason=s.outdated_reason,
                latest_known_version=s.latest_known_version,
                latest_source=s.latest_source,
                collected_at=s.collected_at,
            )
            for s in sw_items
        ],
        findings=[_serialize_finding(f, asset.hostname) for f in active_actionable],
        candidates=[_serialize_finding(f, asset.hostname) for f in candidates],
        historical_fixed=[_serialize_finding(f, asset.hostname) for f in historical_fixed],
    )


@router.get("/scans", response_model=list[VulnerabilityScanRunOut])
def list_vulnerability_scans(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    is_demo = bool(org.demo_mode_enabled)
    runs = (
        db.query(VulnerabilityScanRun)
        .filter(
            VulnerabilityScanRun.organization_id == org.id,
            VulnerabilityScanRun.is_demo == is_demo,
        )
        .order_by(VulnerabilityScanRun.created_at.desc())
        .limit(50)
        .all()
    )
    return [_serialize_scan(r) for r in runs]


@router.post("/scans", response_model=VulnerabilityScanRunOut)
def trigger_vulnerability_scan(
    payload: VulnerabilityScanRequest,
    org: Organization = Depends(get_current_org),
    user: User = Depends(require_role(["Owner", "Admin", "Analyst"])),
    db: Session = Depends(get_db),
):
    if payload.scan_mode not in {"ONLINE_AND_CACHE", "OFFLINE_CACHE_ONLY"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="scan_mode must be ONLINE_AND_CACHE or OFFLINE_CACHE_ONLY",
        )
    try:
        run = run_vulnerability_scan(
            db,
            org=org,
            asset_id=payload.asset_id,
            user=user,
            scan_mode=payload.scan_mode,
            refresh_sources=payload.refresh_sources,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    db.add(
        AuditLog(
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            action="VULNERABILITY_SCAN_RUN",
            target_type="vulnerability_scan_run",
            target_id=run.id,
            details=json.dumps({
                "scan_mode": run.scan_mode,
                "asset_id": run.asset_id,
                "total_findings": run.total_findings,
                "new": run.new_findings_count,
                "fixed": run.fixed_findings_count,
            }),
        )
    )
    db.commit()
    return _serialize_scan(run)


@router.post("/scans/{scan_id}/cancel", response_model=VulnerabilityScanRunOut)
def cancel_vulnerability_scan(
    scan_id: str,
    org: Organization = Depends(get_current_org),
    user: User = Depends(require_role(["Owner", "Admin", "Analyst"])),
    db: Session = Depends(get_db),
):
    is_demo = bool(org.demo_mode_enabled)
    run = (
        db.query(VulnerabilityScanRun)
        .filter(
            VulnerabilityScanRun.id == scan_id,
            VulnerabilityScanRun.organization_id == org.id,
            VulnerabilityScanRun.is_demo == is_demo,
        )
        .first()
    )
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability scan run not found")
    if run.status in {"QUEUED", "RUNNING"}:
        run.status = "CANCELLED"
        run.completed_at = datetime.utcnow()
        db.add(
            AuditLog(
                organization_id=org.id,
                user_id=user.id,
                user_email=user.email,
                action="VULNERABILITY_SCAN_CANCELLED",
                target_type="vulnerability_scan_run",
                target_id=run.id,
                details="{}",
            )
        )
        db.commit()
        db.refresh(run)
    return _serialize_scan(run)


@router.get("/sources", response_model=list[VulnerabilitySourceStatusOut])
def list_vulnerability_sources(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    return [VulnerabilitySourceStatusOut(**s) for s in get_source_status_summary(db).get("sources", [])]


@router.post("/sources/sync")
def sync_sources_endpoint(
    payload: SourceSyncRequest,
    org: Organization = Depends(get_current_org),
    user: User = Depends(require_role(["Owner", "Admin", "Analyst"])),
    db: Session = Depends(get_db),
):
    nvd_targets: list[tuple[str, str]] = []
    osv_packages: list[dict[str, str]] = []
    if payload.sync_installed_software:
        sw_items = (
            db.query(InstalledSoftwareItem)
            .filter(
                InstalledSoftwareItem.organization_id == org.id,
                InstalledSoftwareItem.is_demo == bool(org.demo_mode_enabled),
                InstalledSoftwareItem.is_browser_webapp_shim == False,
            )
            .all()
        )
        seen_nvd = set()
        seen_osv = set()
        for item in sw_items:
            if item.cpe_vendor and item.cpe_product and (item.cpe_vendor, item.cpe_product) not in seen_nvd:
                seen_nvd.add((item.cpe_vendor, item.cpe_product))
                nvd_targets.append((item.cpe_vendor, item.cpe_product))
            if item.ecosystem and item.normalized_version:
                key = (item.ecosystem, item.cpe_product or item.normalized_product, item.normalized_version)
                if key not in seen_osv:
                    seen_osv.add(key)
                    osv_packages.append({
                        "ecosystem": item.ecosystem,
                        "name": item.cpe_product or item.normalized_product,
                        "version": item.normalized_version,
                    })

    result = sync_vulnerability_sources(
        db,
        org_id=org.id,
        sync_kev=payload.sync_kev,
        nvd_targets=nvd_targets,
        osv_packages=osv_packages,
        force_refresh=payload.force_refresh,
    )
    db.add(
        AuditLog(
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            action="VULNERABILITY_SOURCES_SYNCED",
            target_type="vulnerability_sources",
            target_id="global_cache",
            details=json.dumps({"total_upserted": result.get("total_upserted", 0)}),
        )
    )
    db.commit()
    return result
