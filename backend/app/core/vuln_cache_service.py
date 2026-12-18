"""Local vulnerability feed cache manager, freshness tracker, and offline fallback service."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from backend.app.core.crypto import SecretDecryptionError, decrypt_secret
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.vuln_sources import (
    CISA_KEV_URL,
    NVD_CVE_URL,
    OSV_QUERYBATCH_URL,
    CISAKEVAdapter,
    NVDAdapter,
    OSVAdapter,
)
from backend.app.models.auth import EncryptedSecret
from backend.app.models.vulnerabilities import VulnerabilityRecord, VulnerabilitySourceMetadata

DEFAULT_CACHE_TTL_SECONDS = 21600  # 6 hours

SOURCE_DEFINITIONS = {
    "CISA_KEV": (CISA_KEV_URL, CISAKEVAdapter.rate_limit_rule),
    "OSV": (OSV_QUERYBATCH_URL, OSVAdapter.rate_limit_rule),
    "NVD": (NVD_CVE_URL, NVDAdapter.rate_limit_rule),
}


def ensure_source_metadata(db: Session) -> Dict[str, VulnerabilitySourceMetadata]:
    rows: Dict[str, VulnerabilitySourceMetadata] = {}
    for name, (url, rule) in SOURCE_DEFINITIONS.items():
        row = db.query(VulnerabilitySourceMetadata).filter(VulnerabilitySourceMetadata.source_name == name).first()
        if not row:
            from sqlalchemy import text as sa_text
            from backend.app.core.rls_context import is_rls_enforced
            if is_rls_enforced(db):
                db.execute(
                    sa_text(
                        "SELECT public.vuln_upsert_source_metadata(:sn, :eu, :rl, 'UNINITIALIZED', :ttl, 0, NULL, NULL, NULL, NULL, NULL, :ua)"
                    ),
                    {
                        "sn": name,
                        "eu": url,
                        "rl": rule,
                        "ttl": DEFAULT_CACHE_TTL_SECONDS,
                        "ua": datetime.utcnow(),
                    },
                )
                db.flush()
                row = db.query(VulnerabilitySourceMetadata).filter(VulnerabilitySourceMetadata.source_name == name).first()
            else:
                row = VulnerabilitySourceMetadata(
                    source_name=name,
                    endpoint_url=url,
                    rate_limit_rule=rule,
                    status="UNINITIALIZED",
                    cache_ttl_seconds=DEFAULT_CACHE_TTL_SECONDS,
                    record_count=0,
                )
                db.add(row)
                db.flush()
        rows[name] = row
    return rows


def _safe_json_list(raw: Optional[str]) -> List[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def upsert_vulnerability_records(
    db: Session,
    records: List[Dict[str, Any]],
    source_name: str,
    now: Optional[datetime] = None,
) -> Tuple[int, int]:
    """Merge normalized vulnerability records into local SQLite cache without duplicates."""
    ts = now or datetime.utcnow()
    inserted = 0
    updated = 0

    from sqlalchemy import text as sa_text
    from backend.app.core.rls_context import is_rls_enforced
    rls_on = is_rls_enforced(db)

    for item in records or []:
        vid = str(item.get("vuln_id") or "").strip()
        if not vid:
            continue
        existing = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.vuln_id == vid).first()
        attr_entry = {"source": source_name, "retrieved_at": serialize_utc_datetime(item.get("fetched_at") or ts)}

        if rls_on:
            sources = _safe_json_list(existing.sources_json) if existing else []
            if not any(isinstance(s, dict) and s.get("source") == source_name for s in sources):
                sources.append(attr_entry)
            else:
                for s in sources:
                    if isinstance(s, dict) and s.get("source") == source_name:
                        s["retrieved_at"] = attr_entry["retrieved_at"]
            ranges = _safe_json_list(existing.affected_ranges_json) if existing else []
            for r in item.get("affected_ranges") or []:
                if r not in ranges:
                    ranges.append(r)
            fixed = _safe_json_list(existing.fixed_versions_json) if existing else []
            for fv in item.get("fixed_versions") or []:
                if fv not in fixed:
                    fixed.append(fv)
            urls = _safe_json_list(existing.advisory_urls_json) if existing else []
            for u in item.get("advisory_urls") or []:
                if u not in urls:
                    urls.append(u)
            db.execute(
                sa_text(
                    "SELECT public.vuln_upsert_record(:vid, :cid, :sp, :sj, :ti, :de, :cs, :cv, :sev, :ik, :kda, :kdd, :kra, :ar, :fv, :au, :rs, :pa, :lma, :fa)"
                ),
                {
                    "vid": vid,
                    "cid": item.get("cve_id"),
                    "sp": source_name,
                    "sj": json.dumps(sources),
                    "ti": str(item.get("title") or vid)[:255],
                    "de": str(item.get("description") or vid)[:4000],
                    "cs": item.get("cvss_score"),
                    "cv": item.get("cvss_vector"),
                    "sev": str(item.get("severity") or "Medium"),
                    "ik": bool(item.get("is_kev", False)),
                    "kda": item.get("kev_date_added"),
                    "kdd": item.get("kev_due_date"),
                    "kra": item.get("kev_required_action"),
                    "ar": json.dumps(ranges),
                    "fv": json.dumps(fixed),
                    "au": json.dumps(urls),
                    "rs": item.get("remediation_summary"),
                    "pa": item.get("published_at"),
                    "lma": item.get("last_modified_at"),
                    "fa": ts,
                },
            )
            if existing:
                updated += 1
            else:
                inserted += 1
            continue

        if existing:
            sources = _safe_json_list(existing.sources_json)
            if not any(isinstance(s, dict) and s.get("source") == source_name for s in sources):
                sources.append(attr_entry)
            else:
                for s in sources:
                    if isinstance(s, dict) and s.get("source") == source_name:
                        s["retrieved_at"] = attr_entry["retrieved_at"]
            existing.sources_json = json.dumps(sources)

            if item.get("cvss_score") is not None:
                existing.cvss_score = item["cvss_score"]
                existing.cvss_vector = item.get("cvss_vector") or existing.cvss_vector
                existing.severity = item.get("severity") or existing.severity
            if item.get("is_kev"):
                existing.is_kev = True
                existing.kev_date_added = item.get("kev_date_added") or existing.kev_date_added
                existing.kev_due_date = item.get("kev_due_date") or existing.kev_due_date
                existing.kev_required_action = item.get("kev_required_action") or existing.kev_required_action
            if item.get("description") and len(item["description"]) > len(existing.description or ""):
                existing.description = item["description"]

            ranges = _safe_json_list(existing.affected_ranges_json)
            for r in item.get("affected_ranges") or []:
                if r not in ranges:
                    ranges.append(r)
            existing.affected_ranges_json = json.dumps(ranges)

            fixed = _safe_json_list(existing.fixed_versions_json)
            for fv in item.get("fixed_versions") or []:
                if fv not in fixed:
                    fixed.append(fv)
            existing.fixed_versions_json = json.dumps(fixed)

            urls = _safe_json_list(existing.advisory_urls_json)
            for u in item.get("advisory_urls") or []:
                if u not in urls:
                    urls.append(u)
            existing.advisory_urls_json = json.dumps(urls)

            if item.get("remediation_summary") and not existing.remediation_summary:
                existing.remediation_summary = item["remediation_summary"]
            existing.fetched_at = ts
            updated += 1
        else:
            rec = VulnerabilityRecord(
                vuln_id=vid,
                cve_id=item.get("cve_id"),
                source_primary=source_name,
                sources_json=json.dumps([attr_entry]),
                title=str(item.get("title") or vid)[:255],
                description=str(item.get("description") or vid)[:4000],
                cvss_score=item.get("cvss_score"),
                cvss_vector=item.get("cvss_vector"),
                severity=str(item.get("severity") or "Medium"),
                is_kev=bool(item.get("is_kev", False)),
                kev_date_added=item.get("kev_date_added"),
                kev_due_date=item.get("kev_due_date"),
                kev_required_action=item.get("kev_required_action"),
                affected_ranges_json=json.dumps(item.get("affected_ranges") or []),
                fixed_versions_json=json.dumps(item.get("fixed_versions") or []),
                advisory_urls_json=json.dumps(item.get("advisory_urls") or []),
                remediation_summary=item.get("remediation_summary"),
                fetched_at=ts,
            )
            db.add(rec)
            inserted += 1

    db.flush()
    return inserted, updated


def resolve_optional_nvd_key(db: Session, org_id: str) -> Optional[str]:
    """Read optional free NVD API key from EncryptedSecret vault strictly in memory."""
    row = (
        db.query(EncryptedSecret)
        .filter(EncryptedSecret.organization_id == org_id, EncryptedSecret.provider == "nvd")
        .first()
    )
    if not row:
        return None
    try:
        return decrypt_secret(row.encrypted_value)
    except SecretDecryptionError:
        return None


def get_source_status_summary(db: Session, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Return freshness, cache age, and stale-data warnings for OSV, NVD, and CISA KEV."""
    ts = now or datetime.utcnow()
    meta_map = ensure_source_metadata(db)
    total_cached = db.query(VulnerabilityRecord).count()

    sources_out: List[Dict[str, Any]] = []
    oldest_age: Optional[int] = None
    any_stale = False

    for name in ("CISA_KEV", "NVD", "OSV"):
        m = meta_map[name]
        if m.last_success_at:
            age = max(0, int((ts - m.last_success_at).total_seconds()))
            is_stale = age > m.cache_ttl_seconds
            oldest_age = age if oldest_age is None else max(oldest_age, age)
        else:
            age = None
            is_stale = total_cached == 0 or m.status in ("ERROR", "UNINITIALIZED")
        if is_stale:
            any_stale = True
        sources_out.append(
            {
                "source_name": m.source_name,
                "endpoint_url": m.endpoint_url,
                "rate_limit_rule": m.rate_limit_rule,
                "status": "STALE" if (m.last_success_at and is_stale and m.status == "READY") else m.status,
                "record_count": m.record_count,
                "cache_age_seconds": age,
                "cache_ttl_seconds": m.cache_ttl_seconds,
                "is_stale": is_stale,
                "last_sync_at": serialize_utc_datetime(m.last_sync_at),
                "last_success_at": serialize_utc_datetime(m.last_success_at),
                "last_error": m.last_error,
            }
        )

    warning = None
    if total_cached == 0:
        warning = "Local vulnerability cache is empty. Sync free feeds (CISA KEV / NVD / OSV) or run an online scan."
    elif any_stale:
        warning = "One or more vulnerability caches are stale or uninitialized; offline scans use cached records."

    return {
        "total_cached_records": total_cached,
        "cache_age_seconds": oldest_age,
        "any_stale": any_stale,
        "offline_usable": total_cached > 0,
        "stale_warning": warning,
        "sources": sources_out,
    }


def sync_vulnerability_sources(
    db: Session,
    org_id: str,
    sync_kev: bool = True,
    nvd_targets: Optional[List[Tuple[str, str]]] = None,
    osv_packages: Optional[List[Dict[str, str]]] = None,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """Sync CISA KEV and optional sanitized CPE/package queries into local SQLite cache."""
    now = datetime.utcnow()
    meta_map = ensure_source_metadata(db)
    summary: Dict[str, Any] = {"synced": {}, "errors": []}

    # 1. CISA KEV conditional sync
    if sync_kev:
        kev_meta = meta_map["CISA_KEV"]
        kev_meta.last_sync_at = now
        res = CISAKEVAdapter().fetch_catalog(
            etag=None if force_refresh else kev_meta.etag,
            last_modified=None if force_refresh else kev_meta.last_modified_header,
        )
        if res["ok"]:
            kev_meta.status = "READY"
            kev_meta.last_success_at = now
            kev_meta.last_error = None
            kev_meta.etag = res.get("etag") or kev_meta.etag
            kev_meta.last_modified_header = res.get("last_modified") or kev_meta.last_modified_header
            if not res.get("not_modified"):
                ins, upd = upsert_vulnerability_records(db, res["records"], "CISA_KEV", now=now)
                kev_meta.record_count = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.is_kev == True).count()
                summary["synced"]["CISA_KEV"] = {"inserted": ins, "updated": upd, "not_modified": False}
            else:
                summary["synced"]["CISA_KEV"] = {"inserted": 0, "updated": 0, "not_modified": True}
        else:
            kev_meta.status = "ERROR"
            kev_meta.last_error = str(res.get("error") or "KEV sync error")[:500]
            summary["errors"].append(kev_meta.last_error)

    # 2. Targeted NVD 2.0 CPE queries (respecting 5 req / 30s or 50 req / 30s with key)
    nvd_target_details: List[Dict[str, Any]] = []
    nvd_retries_total = 0
    if nvd_targets:
        nvd_meta = meta_map["NVD"]
        nvd_meta.last_sync_at = now
        nvd_key = resolve_optional_nvd_key(db, org_id)
        nvd_adapter = NVDAdapter(api_key=nvd_key)
        total_ins = 0
        total_upd = 0
        any_ok = False
        for cpe_vendor, cpe_product in nvd_targets:
            nres = nvd_adapter.fetch_recent_cves_for_cpe(
                cpe_vendor=cpe_vendor,
                cpe_product=cpe_product,
                results_per_page=100,
                max_pages=3,
            )
            nvd_retries_total += int(nres.get("retries") or 0)
            target_key = f"{cpe_vendor}:{cpe_product}"
            if nres["ok"]:
                any_ok = True
                ins, upd = upsert_vulnerability_records(db, nres["records"], "NVD", now=now)
                total_ins += ins
                total_upd += upd
                nvd_target_details.append({
                    "target": target_key,
                    "ok": True,
                    "total_results": int(nres.get("total_results") or 0),
                    "fetched_records": len(nres.get("records") or []),
                    "pages_fetched": int(nres.get("pages_fetched") or 1),
                    "pagination_complete": bool(nres.get("pagination_complete", True)),
                    "limited_reason": nres.get("limited_reason"),
                    "retries": int(nres.get("retries") or 0),
                })
                if nres.get("error"):
                    summary["errors"].append(f"{target_key}: {nres['error']}")
            else:
                err_msg = str(nres.get("error") or "NVD query failed")[:500]
                nvd_meta.last_error = err_msg
                summary["errors"].append(f"{target_key}: {err_msg}")
                nvd_target_details.append({
                    "target": target_key,
                    "ok": False,
                    "total_results": 0,
                    "fetched_records": 0,
                    "pages_fetched": 0,
                    "pagination_complete": False,
                    "limited_reason": err_msg,
                    "retries": int(nres.get("retries") or 0),
                })
        if any_ok:
            nvd_meta.status = "READY"
            nvd_meta.last_success_at = now
            if not summary["errors"]:
                nvd_meta.last_error = None
            nvd_meta.record_count = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.source_primary == "NVD").count()
            summary["synced"]["NVD"] = {"inserted": total_ins, "updated": total_upd}
        elif summary["errors"]:
            nvd_meta.status = "ERROR"

    summary["nvd_coverage"] = {
        "targets_requested": len(nvd_targets or []),
        "targets_queried": len(nvd_target_details),
        "targets_succeeded": sum(1 for d in nvd_target_details if d["ok"]),
        "targets_failed": sum(1 for d in nvd_target_details if not d["ok"]),
        "pagination_complete_all": all(d["pagination_complete"] for d in nvd_target_details) if nvd_target_details else True,
        "retries": nvd_retries_total,
        "details": nvd_target_details,
    }

    # 3. Targeted OSV ecosystem package queries
    osv_queried_count = 0
    if osv_packages:
        osv_meta = meta_map["OSV"]
        osv_meta.last_sync_at = now
        osv_queried_count = len(osv_packages)
        ores = OSVAdapter().query_packages(osv_packages)
        if ores["ok"]:
            ins, upd = upsert_vulnerability_records(db, ores["records"], "OSV", now=now)
            osv_meta.status = "READY"
            osv_meta.last_success_at = now
            osv_meta.last_error = None
            osv_meta.record_count = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.source_primary == "OSV").count()
            summary["synced"]["OSV"] = {"inserted": ins, "updated": upd}
        else:
            osv_meta.status = "ERROR"
            osv_meta.last_error = str(ores.get("error") or "OSV sync error")[:500]
            summary["errors"].append(osv_meta.last_error)

    summary["osv_coverage"] = {
        "packages_queried": osv_queried_count,
    }

    from sqlalchemy import text as sa_text
    from backend.app.core.rls_context import is_rls_enforced
    if is_rls_enforced(db):
        for m in meta_map.values():
            params = {
                "sn": m.source_name,
                "eu": m.endpoint_url,
                "rl": m.rate_limit_rule,
                "st": m.status,
                "ttl": m.cache_ttl_seconds,
                "rc": m.record_count,
                "et": m.etag,
                "lmh": m.last_modified_header,
                "lsa": m.last_sync_at,
                "lsu": m.last_success_at,
                "le": m.last_error,
                "ua": now,
            }
            if m in db:
                db.expunge(m)
            db.execute(
                sa_text(
                    "SELECT public.vuln_upsert_source_metadata(:sn, :eu, :rl, :st, :ttl, :rc, :et, :lmh, :lsa, :lsu, :le, :ua)"
                ),
                params,
            )

    db.commit()
    summary["status"] = get_source_status_summary(db, now=now)
    return summary
