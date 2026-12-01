"""Phase 6 M06 Threat Intelligence service: IOC normalization, dedup, scoring, feeds, and cross-module matching."""
import hashlib
import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app.models.events import SecurityEvent, ThreatIndicator, ThreatIntelCache, ThreatIntelFeedRun
from backend.app.models.vulnerabilities import VulnerabilityFinding

logger = logging.getLogger("sentinel.threat_intel")

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")

# Allowlisted zero-cost public threat feeds (HTTPS only, SSRF-safe)
PUBLIC_FEEDS: Dict[str, Dict[str, str]] = {
    "feodo_tracker_ip": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        "attribution": "abuse.ch Feodo Tracker (CC0 / Public Threat Feed)",
        "format": "feodo_json",
    },
    "urlhaus_recent": {
        "url": "https://urlhaus.abuse.ch/downloads/json_recent/",
        "attribution": "abuse.ch URLhaus (CC0 / Public Threat Feed)",
        "format": "urlhaus_json",
    },
}


def normalize_ioc(raw_value: str, explicit_type: Optional[str] = None) -> Tuple[str, str]:
    """
    Validate and normalize an IOC into (indicator_type, normalized_value).
    Supported types: IPv4, IPv6, Domain, URL, Hash.
    """
    val = (raw_value or "").strip()
    if not val or len(val) > 500:
        raise ValueError("IOC value must be non-empty and <= 500 characters.")

    kind = (explicit_type or "").strip()
    if not kind or kind.lower() in ("ip", "ipv4", "ipv6"):
        try:
            ip_obj = ipaddress.ip_address(val)
            return ("IPv4" if ip_obj.version == 4 else "IPv6"), str(ip_obj)
        except ValueError:
            if kind:
                raise ValueError(f"Invalid {kind} address: '{val}'")

    low = val.lower()
    if kind.lower() == "hash" or (not kind and _HASH_RE.match(low)):
        if not _HASH_RE.match(low):
            raise ValueError("Hash IOC must be valid MD5 (32), SHA-1 (40), or SHA-256 (64) hex.")
        return "Hash", low

    if kind.lower() == "url" or (not kind and (low.startswith("http://") or low.startswith("https://"))):
        parsed = urlparse(val)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid URL IOC: '{val}'")
        norm_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or ''}"
        if parsed.query:
            norm_url += f"?{parsed.query}"
        return "URL", norm_url[:255]

    if kind.lower() == "domain" or not kind:
        dom = low.rstrip(".")
        if _DOMAIN_RE.match(dom):
            return "Domain", dom
        if kind.lower() == "domain":
            raise ValueError(f"Invalid Domain IOC: '{val}'")

    raise ValueError(f"Unsupported or invalid IOC format: '{val}'")


def compute_ioc_dedup_hash(
    organization_id: Optional[str],
    is_demo: bool,
    indicator_type: str,
    normalized_value: str,
) -> str:
    parts = [organization_id or "global", "1" if is_demo else "0", indicator_type, normalized_value]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def score_ioc_reputation(
    *,
    confidence: int,
    has_supporting_evidence: bool,
    source: str,
    explicit_reputation: Optional[str] = None,
) -> Tuple[str, str, str]:
    """
    Compute (reputation_tier, severity, score_explanation) transparently.
    Never labels an IOC CONFIRMED_THREAT without supporting evidence and sufficient confidence.
    """
    conf = max(0, min(100, int(confidence)))
    rep = (explicit_reputation or "").strip()

    if rep.lower() == "benign" and has_supporting_evidence:
        return (
            "BENIGN",
            "Informational",
            f"Verified benign by {source} (confidence {conf}/100).",
        )

    if not has_supporting_evidence or conf < 40:
        return (
            "UNCERTAIN",
            "Low",
            f"Insufficient corroborating evidence or low confidence ({conf}/100) from {source}; treated as UNCERTAIN.",
        )

    if conf >= 75:
        sev = "Critical" if conf >= 90 else "High"
        return (
            "CONFIRMED_THREAT",
            sev,
            f"Confirmed threat intelligence from {source} with confidence {conf}/100 and supporting indicator evidence.",
        )

    return (
        "SUSPICIOUS",
        "Medium",
        f"Moderate-confidence ({conf}/100) suspicious indicator reported by {source}; analyst verification advised.",
    )


def upsert_threat_indicator(
    db: Session,
    *,
    organization_id: Optional[str],
    is_demo: bool,
    raw_value: str,
    indicator_type: Optional[str] = None,
    threat_type: str = "ThreatIndicator",
    source: str = "Sentinel Feed",
    confidence: int = 50,
    description: Optional[str] = None,
    reference: Optional[str] = None,
    source_timestamp: Optional[datetime] = None,
    ttl_hours: int = 72,
    has_supporting_evidence: bool = True,
    explicit_reputation: Optional[str] = None,
    raw_data: Optional[Dict[str, Any]] = None,
) -> Tuple[ThreatIndicator, bool]:
    """Normalize, score, and deterministically upsert a ThreatIndicator without duplicates."""
    norm_type, norm_val = normalize_ioc(raw_value, indicator_type)
    dedup_hash = compute_ioc_dedup_hash(organization_id, is_demo, norm_type, norm_val)
    rep_tier, severity, explanation = score_ioc_reputation(
        confidence=confidence,
        has_supporting_evidence=has_supporting_evidence,
        source=source,
        explicit_reputation=explicit_reputation,
    )

    now = datetime.utcnow()
    expires_at = now + timedelta(hours=max(1, ttl_hours))
    existing = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.organization_id == organization_id,
            ThreatIndicator.is_demo == is_demo,
            ThreatIndicator.dedup_hash == dedup_hash,
        )
        .first()
    )
    if existing:
        existing.hit_count = (existing.hit_count or 1) + 1
        existing.last_seen = now
        existing.source_timestamp = source_timestamp or now
        existing.expires_at = expires_at
        if confidence >= (existing.confidence or 0):
            existing.confidence = max(0, min(100, int(confidence)))
            existing.reputation_tier = rep_tier
            existing.severity = severity
            existing.score_explanation = explanation
        if description:
            existing.description = description
        if raw_data is not None:
            existing.raw_data = json.dumps(raw_data, default=str)
        db.flush()
        return existing, False

    row = ThreatIndicator(
        organization_id=organization_id,
        indicator_type=norm_type,
        indicator_value=norm_val,
        threat_type=threat_type[:100],
        severity=severity,
        source=source[:100],
        description=description or explanation,
        confidence=max(0, min(100, int(confidence))),
        first_seen=now,
        last_seen=now,
        reference=reference[:500] if reference else None,
        source_timestamp=source_timestamp or now,
        expires_at=expires_at,
        raw_data=json.dumps(raw_data, default=str) if raw_data is not None else None,
        dedup_hash=dedup_hash,
        reputation_tier=rep_tier,
        score_explanation=explanation,
        hit_count=1,
        is_demo=is_demo,
        created_at=now,
    )
    db.add(row)
    db.flush()
    return row, True


def ingest_feed_records(
    db: Session,
    *,
    organization_id: Optional[str],
    is_demo: bool,
    feed_name: str,
    records: List[Dict[str, Any]],
    source_url: Optional[str] = None,
    ttl_hours: int = 72,
) -> ThreatIntelFeedRun:
    """Ingest a batch of IOC records with deterministic deduplication and audit run tracking."""
    now = datetime.utcnow()
    run = ThreatIntelFeedRun(
        organization_id=organization_id,
        is_demo=is_demo,
        feed_name=feed_name[:100],
        source_url=source_url,
        status="COMPLETED",
        records_fetched=len(records),
        records_upserted=0,
        records_skipped=0,
        started_at=now,
    )
    db.add(run)
    db.flush()

    upserted = 0
    skipped = 0
    for rec in records[:1000]:
        val = rec.get("indicator_value") or rec.get("value")
        if not val:
            skipped += 1
            continue
        try:
            evidence_present = bool(rec.get("evidence") or rec.get("reference") or rec.get("threat_type"))
            _ind, _is_new = upsert_threat_indicator(
                db,
                organization_id=organization_id,
                is_demo=is_demo,
                raw_value=str(val),
                indicator_type=rec.get("indicator_type"),
                threat_type=str(rec.get("threat_type") or "FeedIndicator"),
                source=str(rec.get("source") or feed_name),
                confidence=int(rec.get("confidence", 50)),
                description=rec.get("description"),
                reference=rec.get("reference"),
                ttl_hours=ttl_hours,
                has_supporting_evidence=evidence_present,
                explicit_reputation=rec.get("reputation"),
                raw_data=rec,
            )
            upserted += 1
        except ValueError:
            skipped += 1

    run.records_upserted = upserted
    run.records_skipped = skipped
    run.completed_at = datetime.utcnow()
    db.commit()
    db.refresh(run)
    return run


async def fetch_and_ingest_public_feed(
    db: Session,
    *,
    organization_id: str,
    is_demo: bool,
    feed_key: str,
) -> ThreatIntelFeedRun:
    """Fetch an allowlisted free public threat feed with safe timeouts and failure recording."""
    meta = PUBLIC_FEEDS.get(feed_key)
    if not meta:
        raise ValueError(f"Unsupported public feed '{feed_key}'. Allowed: {sorted(PUBLIC_FEEDS.keys())}")
    if urlparse(meta["url"]).scheme != "https":
        raise ValueError(f"Public feed '{feed_key}' must use HTTPS.")

    from backend.app.config import settings
    headers: Dict[str, str] = {}
    if settings.ABUSECH_AUTH_KEY and not settings.ABUSECH_AUTH_KEY.startswith("your-"):
        headers["Auth-Key"] = settings.ABUSECH_AUTH_KEY

    now = datetime.utcnow()
    run = ThreatIntelFeedRun(
        organization_id=organization_id,
        is_demo=is_demo,
        feed_name=feed_key,
        source_url=meta["url"],
        status="FAILED",
        started_at=now,
    )
    db.add(run)
    db.flush()

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(meta["url"], headers=headers)
            if resp.status_code == 410 and feed_key == "urlhaus_recent":
                run.error_message = (
                    "URLhaus legacy unauthenticated export retired (HTTP 410). "
                    "Configure optional free ABUSECH_AUTH_KEY from auth.abuse.ch or use Feodo Tracker."
                )
                run.completed_at = datetime.utcnow()
                db.commit()
                return run
            if resp.status_code != 200:
                run.error_message = f"HTTP {resp.status_code} from {meta['url']}"
                run.completed_at = datetime.utcnow()
                db.commit()
                return run
            data = resp.json()
    except Exception as exc:
        run.error_message = f"Feed fetch failed ({type(exc).__name__})"
        run.completed_at = datetime.utcnow()
        db.commit()
        return run

    parsed_records: List[Dict[str, Any]] = []
    if meta["format"] == "feodo_json" and isinstance(data, list):
        for item in data[:250]:
            ip = item.get("ip_address")
            if ip:
                parsed_records.append({
                    "indicator_value": ip,
                    "indicator_type": "IPv4",
                    "threat_type": item.get("malware") or "Botnet C2",
                    "source": meta["attribution"],
                    "confidence": 85 if item.get("status") == "online" else 65,
                    "reference": meta["url"],
                    "evidence": {"status": item.get("status"), "port": item.get("port")},
                })
    elif meta["format"] == "urlhaus_json" and isinstance(data, dict):
        for _uid, items in list(data.items())[:250]:
            if isinstance(items, list) and items:
                u = items[0]
                if u.get("url"):
                    parsed_records.append({
                        "indicator_value": u["url"],
                        "indicator_type": "URL",
                        "threat_type": u.get("threat") or "Malware Distribution",
                        "source": meta["attribution"],
                        "confidence": 85 if u.get("url_status") == "online" else 60,
                        "reference": u.get("urlhaus_reference") or meta["url"],
                        "evidence": {"url_status": u.get("url_status"), "tags": u.get("tags")},
                    })

    run.records_fetched = len(parsed_records)
    upserted = 0
    skipped = 0
    for rec in parsed_records:
        try:
            upsert_threat_indicator(
                db,
                organization_id=organization_id,
                is_demo=is_demo,
                raw_value=rec["indicator_value"],
                indicator_type=rec["indicator_type"],
                threat_type=rec["threat_type"],
                source=rec["source"],
                confidence=rec["confidence"],
                reference=rec["reference"],
                has_supporting_evidence=True,
                raw_data=rec,
            )
            upserted += 1
        except ValueError:
            skipped += 1

    run.status = "COMPLETED"
    run.records_upserted = upserted
    run.records_skipped = skipped
    run.completed_at = datetime.utcnow()
    db.commit()
    db.refresh(run)
    return run


def lookup_ioc(
    db: Session,
    *,
    organization_id: str,
    is_demo: bool,
    raw_value: str,
    indicator_type: Optional[str] = None,
) -> Dict[str, Any]:
    """Lookup any IOC (IP, Domain, URL, Hash) in org/global feeds and cache with freshness info."""
    norm_type, norm_val = normalize_ioc(raw_value, indicator_type)
    now = datetime.utcnow()

    matches = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.is_demo == is_demo,
            ThreatIndicator.indicator_type == norm_type,
            ThreatIndicator.indicator_value == norm_val,
            or_(ThreatIndicator.organization_id == organization_id, ThreatIndicator.organization_id.is_(None)),
        )
        .order_by(ThreatIndicator.confidence.desc())
        .all()
    )

    active = [m for m in matches if not m.expires_at or m.expires_at >= now]
    if active:
        top = active[0]
        return {
            "indicator_value": norm_val,
            "indicator_type": norm_type,
            "reputation_tier": top.reputation_tier,
            "severity": top.severity,
            "confidence": top.confidence,
            "score_explanation": top.score_explanation or top.description,
            "source": top.source,
            "first_seen": top.first_seen,
            "last_seen": top.last_seen,
            "expires_at": top.expires_at,
            "is_stale": False,
            "match_count": len(active),
        }

    if matches:
        stale = matches[0]
        return {
            "indicator_value": norm_val,
            "indicator_type": norm_type,
            "reputation_tier": "UNCERTAIN",
            "severity": "Low",
            "confidence": stale.confidence,
            "score_explanation": f"Cached indicator from {stale.source} expired at {stale.expires_at}; refresh feed before treating as active.",
            "source": stale.source,
            "first_seen": stale.first_seen,
            "last_seen": stale.last_seen,
            "expires_at": stale.expires_at,
            "is_stale": True,
            "match_count": len(matches),
        }

    return {
        "indicator_value": norm_val,
        "indicator_type": norm_type,
        "reputation_tier": "UNCERTAIN",
        "severity": "Informational",
        "confidence": 0,
        "score_explanation": "No active threat intelligence records match this indicator.",
        "source": "None",
        "first_seen": None,
        "last_seen": None,
        "expires_at": None,
        "is_stale": False,
        "match_count": 0,
    }


def match_event_against_threat_intel(db: Session, event: SecurityEvent) -> List[ThreatIndicator]:
    """
    Match an incoming SecurityEvent against active CONFIRMED_THREAT/SUSPICIOUS indicators
    (never UNCERTAIN/BENIGN or expired indicators).
    """
    candidates: List[str] = []
    if event.source_ip:
        candidates.append(event.source_ip.strip())
    if event.destination_ip:
        candidates.append(event.destination_ip.strip())
    for raw_blob in (event.metadata_json, event.raw_payload):
        if raw_blob:
            try:
                parsed = json.loads(raw_blob)
                if isinstance(parsed, dict):
                    for k in ("domain", "url", "file_hash", "sha256", "md5"):
                        if parsed.get(k):
                            candidates.append(str(parsed[k]).strip().lower())
            except Exception:
                pass

    if not candidates:
        return []

    now = datetime.utcnow()
    matched = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.is_demo == bool(event.is_demo),
            or_(ThreatIndicator.organization_id == event.organization_id, ThreatIndicator.organization_id.is_(None)),
            ThreatIndicator.indicator_value.in_(list(dict.fromkeys(candidates))),
            ThreatIndicator.reputation_tier.in_(["CONFIRMED_THREAT", "SUSPICIOUS"]),
            or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at >= now),
        )
        .all()
    )
    return matched


def get_vulnerability_threat_context(
    db: Session,
    *,
    organization_id: str,
    is_demo: bool,
) -> List[Dict[str, Any]]:
    """
    Read-only M05 + M06 correlation: enrich active KEV/Critical VulnerabilityFindings with
    active ThreatIndicator counts without duplicating VulnerabilityFinding rows.
    """
    vulns = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.organization_id == organization_id,
            VulnerabilityFinding.is_demo == is_demo,
            VulnerabilityFinding.is_fixed == False,
            VulnerabilityFinding.match_classification == "CONFIRMED",
        )
        .order_by(VulnerabilityFinding.priority_score.desc())
        .limit(50)
        .all()
    )
    now = datetime.utcnow()
    active_iocs = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.is_demo == is_demo,
            or_(ThreatIndicator.organization_id == organization_id, ThreatIndicator.organization_id.is_(None)),
            ThreatIndicator.reputation_tier == "CONFIRMED_THREAT",
            or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at >= now),
        )
        .count()
    )
    return [
        {
            "finding_id": v.id,
            "cve_id": v.cve_id,
            "severity": v.severity,
            "is_kev": v.is_kev,
            "affected_product": v.affected_product,
            "active_confirmed_org_iocs": active_iocs,
            "risk_note": "CISA KEV actively exploited" if v.is_kev else "Monitor against active threat feeds",
        }
        for v in vulns
    ]
