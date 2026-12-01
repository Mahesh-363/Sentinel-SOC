import json
import logging
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.app.models.events import SecurityEvent, ThreatIndicator
from backend.app.models.detections import DetectionRule, DetectionResult, CorrelatedEventGroup
from backend.app.models.incidents import Incident, IncidentEvent, IncidentTimelineEntry
from backend.app.models.network import NetworkDevice
from backend.app.core.notification_service import send_notification
from backend.app.core.mitre_attack import get_mitre_for_rule_code
from backend.app.core.sigma_importer import evaluate_sigma_rule_against_event

logger = logging.getLogger("sentinel.detections")

def seed_default_detection_rules(db: Session, organization_id: Optional[str] = None):
    """
    Seeds comprehensive detection rules catalog scoped to organization_id (or global template if None).
    """
    default_rules = [
        # 1. Single Asset Brute Force
        {
            "rule_code": "AUTH_FAILED_BURST",
            "name": "Repeated Failed Login Attempts (Single Host)",
            "description": "Detects multiple failed authentication attempts from a single source against a host within a 5-minute window.",
            "severity": "High",
            "category": "Authentication",
            "is_correlation_rule": False,
            "time_window_seconds": 300,
            "threshold": 5,
            "parameters_json": json.dumps({"threshold": 5, "window_seconds": 300})
        },
        # 2. Distributed Brute Force / Multi-Asset Stuffing
        {
            "rule_code": "AUTH_FAILED_MULTI_ASSET",
            "name": "Distributed Credential Stuffing Across Multiple Assets",
            "description": "Identifies an external or internal source IP attempting failed logins across 3 or more distinct hosts, indicating horizontal credential spray.",
            "severity": "Critical",
            "category": "Authentication",
            "is_correlation_rule": True,
            "time_window_seconds": 600,
            "threshold": 3,
            "correlation_pattern": "MULTI_ASSET_AUTH_FAIL",
            "parameters_json": json.dumps({"asset_count_threshold": 3, "window_seconds": 600})
        },
        # 3. Port Scan Indicators
        {
            "rule_code": "PORT_SCAN_ACTIVITY",
            "name": "Port Scan Activity Detected",
            "description": "Detects rapid connection probes across 5 or more distinct destination ports from a single IP address in a short time frame.",
            "severity": "Medium",
            "category": "Network",
            "is_correlation_rule": False,
            "time_window_seconds": 60,
            "threshold": 5,
            "parameters_json": json.dumps({"port_count_threshold": 5, "window_seconds": 60})
        },
        # 4. Threat Intel Match
        {
            "rule_code": "MALICIOUS_IP_MATCH",
            "name": "Connection to Known Malicious Threat Indicator",
            "description": "Identifies network connections involving an IP address confirmed in global threat intelligence indicators.",
            "severity": "Critical",
            "category": "Threat Intelligence",
            "is_correlation_rule": False,
            "time_window_seconds": 60,
            "threshold": 1,
            "parameters_json": json.dumps({"confidence_min": 70})
        },
        # 5. Unusual Outbound C2 Ports
        {
            "rule_code": "UNUSUAL_OUTBOUND_CONN",
            "name": "Unusual Outbound Network Connection",
            "description": "Flags outbound connections to suspicious external ports (4444, 1337, 6667, 31337, 8888, 9999) commonly associated with reverse shells and C2 beacons.",
            "severity": "High",
            "category": "Network",
            "is_correlation_rule": False,
            "time_window_seconds": 60,
            "threshold": 1,
            "parameters_json": json.dumps({"suspicious_ports": [4444, 1337, 6667, 31337, 8888, 9999]})
        },
        # 6. Rogue LAN Device
        {
            "rule_code": "NEW_UNAUTHORIZED_LAN_DEVICE",
            "name": "New Unauthorized Device on Authorized Subnet",
            "description": "Detects when an unrecognized MAC/IP address is first observed communicating within an authorized local network segment.",
            "severity": "Medium",
            "category": "Asset & LAN",
            "is_correlation_rule": False,
            "time_window_seconds": 300,
            "threshold": 1,
            "parameters_json": json.dumps({"alert_on_new": True})
        },
        # 7. Unusual DNS Metadata (DGA / Tunneling)
        {
            "rule_code": "UNUSUAL_DNS_METADATA",
            "name": "Suspicious DNS Query Pattern (DGA or Data Exfiltration)",
            "description": "Detects high-entropy domain queries, excessively long hostnames, or anomalous TXT record requests consistent with DNS tunneling or malware DGA.",
            "severity": "High",
            "category": "Network",
            "is_correlation_rule": False,
            "time_window_seconds": 120,
            "threshold": 3,
            "parameters_json": json.dumps({"min_entropy": 3.8, "length_threshold": 45})
        },
        # 8. Suspicious Process Execution
        {
            "rule_code": "SUSPICIOUS_PROCESS_ACTIVITY",
            "name": "Suspicious Process Execution (Living-off-the-Land)",
            "description": "Flags execution of dual-use binaries (certutil, encoded powershell, vssadmin, net user /add, /bin/bash -i) indicative of initial access or discovery.",
            "severity": "High",
            "category": "Endpoint",
            "is_correlation_rule": False,
            "time_window_seconds": 60,
            "threshold": 1,
            "parameters_json": json.dumps({
                "keywords": ["powershell -enc", "certutil -urlcache", "vssadmin delete", "net user /add", "whoami /priv", "bash -i"]
            })
        },
        # 9. Privilege Escalation Indicators
        {
            "rule_code": "PRIVILEGE_ESCALATION",
            "name": "Local Privilege Escalation Indicator",
            "description": "Detects suspicious attempts to acquire root or SYSTEM privileges (sudo without TTY, token manipulation, shadow file inspection).",
            "severity": "High",
            "category": "Endpoint",
            "is_correlation_rule": False,
            "time_window_seconds": 60,
            "threshold": 1,
            "parameters_json": json.dumps({"indicators": ["SeDebugPrivilege", "sudo_nopasswd", "shadow_read"]})
        },
        # 10. AWS Risky IAM Modification
        {
            "rule_code": "AWS_RISKY_IAM_MODIFICATION",
            "name": "Risky AWS IAM Policy Modification",
            "description": "Detects privileged policy attachments (AdministratorAccess), unrestricted AssumeRole trust, or root credential access in cloud telemetry.",
            "severity": "High",
            "category": "Cloud Security",
            "is_correlation_rule": False,
            "time_window_seconds": 60,
            "threshold": 1,
            "parameters_json": json.dumps({"critical_policies": ["AdministratorAccess", "*:*"]})
        },
        # 11. AWS Risky S3 Bucket Event
        {
            "rule_code": "AWS_RISKY_S3_EVENT",
            "name": "Risky AWS S3 Public Policy or Ransomware Deletion",
            "description": "Flags S3 bucket policy changes granting public 0.0.0.0/0 read/write or rapid batch deletion events.",
            "severity": "Critical",
            "category": "Cloud Security",
            "is_correlation_rule": False,
            "time_window_seconds": 300,
            "threshold": 1,
            "parameters_json": json.dumps({"monitor_actions": ["PutBucketPolicy", "DeleteObjects"]})
        },
        # 12. AWS GuardDuty High Finding
        {
            "rule_code": "AWS_GUARDDUTY_FINDING",
            "name": "AWS GuardDuty High/Critical Threat Finding",
            "description": "Detects active cloud threat findings reported by AWS GuardDuty (CryptoCurrency:EC2/BitcoinTool, Trojan:EC2/DNSDataExfiltration).",
            "severity": "Critical",
            "category": "Cloud Security",
            "is_correlation_rule": False,
            "time_window_seconds": 60,
            "threshold": 1,
            "parameters_json": json.dumps({"min_severity": "High"})
        },
        # 13. Multi-Stage Attack Correlation
        {
            "rule_code": "MULTI_EVENT_CORRELATION",
            "name": "Correlated Attack Chain (Compromise followed by C2 Beacon)",
            "description": "Correlates multi-step attacker behavior: an authentication failure burst or exploit on a host followed by anomalous outbound network connections within 15 minutes.",
            "severity": "Critical",
            "category": "Correlation",
            "is_correlation_rule": True,
            "time_window_seconds": 900,
            "threshold": 2,
            "correlation_pattern": "BRUTE_FORCE_THEN_C2",
            "parameters_json": json.dumps({"window_seconds": 900})
        }
    ]

    for r in default_rules:
        mitre = get_mitre_for_rule_code(r["rule_code"])
        mitre_tid, mitre_tactic, mitre_name = mitre if mitre else (None, None, None)
        existing = db.query(DetectionRule).filter(
            DetectionRule.organization_id == organization_id,
            DetectionRule.rule_code == r["rule_code"],
        ).first()
        if not existing:
            new_rule = DetectionRule(
                organization_id=organization_id,
                rule_code=r["rule_code"],
                name=r["name"],
                description=r["description"],
                severity=r["severity"],
                category=r["category"],
                is_enabled=True,
                is_correlation_rule=r.get("is_correlation_rule", False),
                time_window_seconds=r.get("time_window_seconds", 300),
                correlation_pattern=r.get("correlation_pattern"),
                threshold=r.get("threshold", 5),
                parameters_json=r["parameters_json"],
                mitre_tactic=mitre_tactic,
                mitre_technique_id=mitre_tid,
                mitre_technique_name=mitre_name,
                rule_version=1,
                rule_source="native",
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow()
            )
            db.add(new_rule)
        else:
            existing.name = r["name"]
            existing.description = r["description"]
            existing.is_correlation_rule = r.get("is_correlation_rule", False)
            existing.correlation_pattern = r.get("correlation_pattern")
            existing.time_window_seconds = r.get("time_window_seconds", 300)
            existing.threshold = r.get("threshold", 5)
            if not existing.mitre_technique_id and mitre_tid:
                existing.mitre_tactic = mitre_tactic
                existing.mitre_technique_id = mitre_tid
                existing.mitre_technique_name = mitre_name

    db.commit()


def _get_enabled_org_rule(db: Session, organization_id: Optional[str], rule_code: str) -> Optional[DetectionRule]:
    """Retrieve an enabled detection rule strictly scoped to the event's organization."""
    return db.query(DetectionRule).filter(
        DetectionRule.organization_id == organization_id,
        DetectionRule.rule_code == rule_code,
        DetectionRule.is_enabled == True,
    ).first()


_ACTIVE_ALERT_STATUSES = ("NEW", "OPEN", "Open", "ACKNOWLEDGED", "INVESTIGATING", "In Review")


def upsert_detection_result(
    db: Session,
    *,
    organization_id: str,
    is_demo: bool,
    rule: DetectionRule,
    title: str,
    description: str,
    evidence: Dict[str, Any],
    confidence: int,
    dedup_key: str,
    related_asset_id: Optional[str] = None,
    related_ip: Optional[str] = None,
    is_simulated: bool = False,
) -> tuple[DetectionResult, bool]:
    """
    Atomically create or update an active DetectionResult keyed by (organization_id, is_demo, dedup_key).
    Returns (detection_result, is_new).
    """
    now = datetime.utcnow()
    existing = (
        db.query(DetectionResult)
        .filter(
            DetectionResult.organization_id == organization_id,
            DetectionResult.is_demo == is_demo,
            DetectionResult.dedup_key == dedup_key,
            DetectionResult.status.in_(_ACTIVE_ALERT_STATUSES),
        )
        .first()
    )
    if existing:
        existing.hit_count = (existing.hit_count or 1) + 1
        existing.last_seen = now
        existing.timestamp = now
        existing.title = title[:255]
        existing.description = description
        existing.evidence_json = json.dumps(evidence, default=str)
        db.flush()
        return existing, False

    det = DetectionResult(
        organization_id=organization_id,
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        title=title[:255],
        description=description,
        evidence_json=json.dumps(evidence, default=str),
        confidence=confidence,
        related_asset_id=related_asset_id,
        related_ip=related_ip,
        is_simulated=is_simulated,
        is_demo=is_demo,
        status="Open",
        dedup_key=dedup_key,
        hit_count=1,
        first_seen=now,
        last_seen=now,
        rule_version=rule.rule_version or 1,
        timestamp=now,
    )
    db.add(det)
    db.flush()
    return det, True


def run_detection_pipeline_for_event(db: Session, event: SecurityEvent) -> List[DetectionResult]:
    """
    Evaluates enabled detection rules against an incoming security event.
    Deterministic, auditable, and independent of external AI services.
    """
    has_org_rules = db.query(DetectionRule.id).filter(
        DetectionRule.organization_id == event.organization_id
    ).first()
    if not has_org_rules:
        seed_default_detection_rules(db, event.organization_id)

    generated_results = []
    
    event_is_demo = bool(getattr(event, "is_demo", False))

    # -------------------------------------------------------------
    # Rule 1: AUTH_FAILED_BURST (Single Host Brute Force)
    # -------------------------------------------------------------
    if event.event_type in ["auth_failure", "failed_login"]:
        rule = _get_enabled_org_rule(db, event.organization_id, "AUTH_FAILED_BURST")
        if rule and event.source_ip:
            params = json.loads(rule.parameters_json or "{}")
            threshold = params.get("threshold", rule.threshold or 5)
            window = params.get("window_seconds", rule.time_window_seconds or 300)
            window_start = event.timestamp - timedelta(seconds=window)
            
            count = db.query(SecurityEvent).filter(
                SecurityEvent.organization_id == event.organization_id,
                SecurityEvent.is_demo == event_is_demo,
                SecurityEvent.event_type.in_(["auth_failure", "failed_login"]),
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.timestamp >= window_start
            ).count()
            
            if count >= threshold:
                det, _is_new = upsert_detection_result(
                    db,
                    organization_id=event.organization_id,
                    is_demo=event_is_demo,
                    rule=rule,
                    title=f"Brute Force Alert: {count} failed logins from {event.source_ip}",
                    description=f"Observed {count} failed authentication attempts within {window}s originating from source IP {event.source_ip}.",
                    evidence={
                        "source_ip": event.source_ip,
                        "failed_attempts": count,
                        "threshold": threshold,
                        "time_window_seconds": window,
                        "triggering_event_id": event.id,
                    },
                    confidence=90,
                    dedup_key=f"AUTH_FAILED_BURST:{event.source_ip}:{event.asset_id or 'org'}",
                    related_asset_id=event.asset_id,
                    related_ip=event.source_ip,
                    is_simulated=event.is_simulated,
                )
                generated_results.append(det)

    # -------------------------------------------------------------
    # Rule 2: AUTH_FAILED_MULTI_ASSET (Distributed Stuffing)
    # -------------------------------------------------------------
    if event.event_type in ["auth_failure", "failed_login"] and event.source_ip:
        rule_multi = _get_enabled_org_rule(db, event.organization_id, "AUTH_FAILED_MULTI_ASSET")
        if rule_multi:
            window = rule_multi.time_window_seconds or 600
            window_start = event.timestamp - timedelta(seconds=window)
            distinct_targets = db.query(func.count(func.distinct(func.coalesce(SecurityEvent.asset_id, SecurityEvent.destination_ip)))).filter(
                SecurityEvent.organization_id == event.organization_id,
                SecurityEvent.is_demo == event_is_demo,
                SecurityEvent.event_type.in_(["auth_failure", "failed_login"]),
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.timestamp >= window_start
            ).scalar() or 0

            if distinct_targets >= (rule_multi.threshold or 3):
                det = DetectionResult(
                    organization_id=event.organization_id,
                    rule_id=rule_multi.id,
                    rule_name=rule_multi.name,
                    severity=rule_multi.severity,
                    title=f"Distributed Credential Stuffing: {distinct_targets} hosts targeted by {event.source_ip}",
                    description=f"Source IP {event.source_ip} attempted failed logins across {distinct_targets} distinct endpoints within {window}s.",
                    evidence_json=json.dumps({
                        "source_ip": event.source_ip,
                        "distinct_assets_targeted": distinct_targets,
                        "threshold": rule_multi.threshold,
                        "window_seconds": window
                    }),
                    confidence=95,
                    related_ip=event.source_ip,
                    is_simulated=event.is_simulated,
                    is_demo=event_is_demo,
                    status="Open",
                    timestamp=datetime.utcnow()
                )
                db.add(det)
                db.flush()
                generated_results.append(det)

    # -------------------------------------------------------------
    # Rule 3: PORT_SCAN_ACTIVITY
    # -------------------------------------------------------------
    if event.event_type in ["port_scan", "network_connection"] and event.source_ip:
        rule = _get_enabled_org_rule(db, event.organization_id, "PORT_SCAN_ACTIVITY")
        if rule:
            params = json.loads(rule.parameters_json or "{}")
            port_threshold = params.get("port_count_threshold", rule.threshold or 5)
            window = params.get("window_seconds", rule.time_window_seconds or 60)
            window_start = event.timestamp - timedelta(seconds=window)
            
            distinct_ports = db.query(func.count(func.distinct(SecurityEvent.destination_port))).filter(
                SecurityEvent.organization_id == event.organization_id,
                SecurityEvent.is_demo == event_is_demo,
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.destination_port.isnot(None),
                SecurityEvent.timestamp >= window_start
            ).scalar() or 0
            
            if distinct_ports >= port_threshold:
                det = DetectionResult(
                    organization_id=event.organization_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    title=f"Port Scan Detected: {distinct_ports} distinct ports probed by {event.source_ip}",
                    description=f"Observed sequential probe attempts to {distinct_ports} ports within {window}s originating from {event.source_ip}.",
                    evidence_json=json.dumps({
                        "source_ip": event.source_ip,
                        "distinct_ports_scanned": distinct_ports,
                        "threshold": port_threshold,
                        "window_seconds": window
                    }),
                    confidence=85,
                    related_asset_id=event.asset_id,
                    related_ip=event.source_ip,
                    is_simulated=event.is_simulated,
                    is_demo=event_is_demo,
                    status="Open",
                    timestamp=datetime.utcnow()
                )
                db.add(det)
                db.flush()
                generated_results.append(det)

    # -------------------------------------------------------------
    # Rule 4: MALICIOUS_IP_MATCH
    # -------------------------------------------------------------
    eval_ips = [ip for ip in [event.source_ip, event.destination_ip] if ip]
    if eval_ips:
        rule = _get_enabled_org_rule(db, event.organization_id, "MALICIOUS_IP_MATCH")
        if rule:
            from sqlalchemy import or_

            match = db.query(ThreatIndicator).filter(
                ThreatIndicator.indicator_value.in_(eval_ips),
                ThreatIndicator.is_demo == event_is_demo,
                or_(
                    ThreatIndicator.organization_id == event.organization_id,
                    ThreatIndicator.organization_id.is_(None),
                ),
            ).first()
            if match:
                det = DetectionResult(
                    organization_id=event.organization_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    title=f"Threat Feed Match: Connection to {match.indicator_value} ({match.threat_type})",
                    description=f"Observed communication with known malicious indicator {match.indicator_value} (Source: {match.source}, Severity: {match.severity}).",
                    evidence_json=json.dumps({
                        "matched_ip": match.indicator_value,
                        "threat_type": match.threat_type,
                        "threat_source": match.source,
                        "confidence": match.confidence,
                        "triggering_event_id": event.id
                    }),
                    confidence=match.confidence,
                    related_asset_id=event.asset_id,
                    related_ip=match.indicator_value,
                    is_simulated=event.is_simulated,
                    is_demo=event_is_demo,
                    status="Open",
                    timestamp=datetime.utcnow()
                )
                db.add(det)
                db.flush()
                generated_results.append(det)

    # -------------------------------------------------------------
    # Rule 5: UNUSUAL_OUTBOUND_CONN (Suspicious C2 Ports)
    # -------------------------------------------------------------
    if event.destination_port:
        rule = _get_enabled_org_rule(db, event.organization_id, "UNUSUAL_OUTBOUND_CONN")
        if rule:
            params = json.loads(rule.parameters_json or "{}")
            suspicious_ports = params.get("suspicious_ports", [4444, 1337, 6667, 31337, 8888, 9999])
            if event.destination_port in suspicious_ports:
                det = DetectionResult(
                    organization_id=event.organization_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    title=f"Suspicious Outbound Port {event.destination_port} to {event.destination_ip or 'Remote'}",
                    description=f"Observed traffic destined for port {event.destination_port}, an anomalous port frequently associated with reverse shells and C2 beaconing.",
                    evidence_json=json.dumps({
                        "destination_port": event.destination_port,
                        "destination_ip": event.destination_ip,
                        "source_ip": event.source_ip,
                        "protocol": event.protocol
                    }),
                    confidence=80,
                    related_asset_id=event.asset_id,
                    related_ip=event.destination_ip,
                    is_simulated=event.is_simulated,
                    is_demo=event_is_demo,
                    status="Open",
                    timestamp=datetime.utcnow()
                )
                db.add(det)
                db.flush()
                generated_results.append(det)

    # -------------------------------------------------------------
    # Rule 6: NEW_UNAUTHORIZED_LAN_DEVICE (Deduplicated per device/IP)
    # -------------------------------------------------------------
    if event.event_type in ["lan_discovery", "lan_device", "unknown_device"]:
        rule = _get_enabled_org_rule(db, event.organization_id, "NEW_UNAUTHORIZED_LAN_DEVICE")
        if rule:
            target_ip = event.source_ip or event.destination_ip
            raw_ev = event.raw_payload or "{}"
            try:
                parsed_raw = json.loads(raw_ev)
            except Exception:
                parsed_raw = {}
            dev_key = str(parsed_raw.get("device_id") or parsed_raw.get("mac_address") or target_ip or "")
            existing_open = db.query(DetectionResult).filter(
                DetectionResult.organization_id == event.organization_id,
                DetectionResult.is_demo == event_is_demo,
                DetectionResult.rule_id == rule.id,
                DetectionResult.status.in_(["Open", "In Review"]),
            ).all()
            already_alerted = any(
                (dev_key and dev_key in (a.evidence_json or "")) or (target_ip and a.related_ip == target_ip)
                for a in existing_open
            )
            if not already_alerted:
                det = DetectionResult(
                    organization_id=event.organization_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    title=event.title or f"Unknown Device Detected on LAN ({target_ip or 'Unknown'})",
                    description=event.description or "Unrecognized endpoint detected on local subnet.",
                    evidence_json=json.dumps({
                        "device_id": parsed_raw.get("device_id"),
                        "mac_address": parsed_raw.get("mac_address"),
                        "ip_address": target_ip,
                        "triggering_event_id": event.id,
                    }),
                    confidence=75,
                    related_asset_id=event.asset_id,
                    related_ip=target_ip,
                    is_simulated=event.is_simulated,
                    is_demo=event_is_demo,
                    status="Open",
                    timestamp=datetime.utcnow()
                )
                db.add(det)
                db.flush()
                generated_results.append(det)

    # -------------------------------------------------------------
    # Rule 8: SUSPICIOUS_PROCESS_ACTIVITY (Living-off-the-Land)
    # -------------------------------------------------------------
    if event.event_type in ["process_exec", "command_exec"] or "powershell" in (event.description or "").lower():
        rule = _get_enabled_org_rule(db, event.organization_id, "SUSPICIOUS_PROCESS_ACTIVITY")
        if rule:
            raw = (event.raw_payload or "") + " " + (event.description or "")
            suspicious_terms = ["powershell -enc", "certutil -urlcache", "vssadmin delete", "net user /add", "whoami /priv", "bash -i"]
            matched_term = next((t for t in suspicious_terms if t in raw.lower()), None)
            if matched_term:
                det = DetectionResult(
                    organization_id=event.organization_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    title=f"Suspicious Process Invocation: {matched_term}",
                    description=f"Observed execution of dual-use command '{matched_term}' on monitored endpoint.",
                    evidence_json=json.dumps({
                        "matched_keyword": matched_term,
                        "title": event.title,
                        "raw_command_excerpt": raw[:200]
                    }),
                    confidence=88,
                    related_asset_id=event.asset_id,
                    is_simulated=event.is_simulated,
                    is_demo=event_is_demo,
                    status="Open",
                    timestamp=datetime.utcnow()
                )
                db.add(det)
                db.flush()
                generated_results.append(det)

    # -------------------------------------------------------------
    # Rule 10: AWS_RISKY_IAM_MODIFICATION
    # -------------------------------------------------------------
    if "iam" in event.event_type.lower() or "administratoraccess" in (event.description or "").lower():
        rule = _get_enabled_org_rule(db, event.organization_id, "AWS_RISKY_IAM_MODIFICATION")
        if rule:
            det = DetectionResult(
                organization_id=event.organization_id,
                rule_id=rule.id,
                rule_name=rule.name,
                severity=rule.severity,
                title="Critical AWS IAM Policy Attachment Detected",
                description=f"Cloud audit recorded privileged policy attachment: {event.description}",
                evidence_json=json.dumps({
                    "service": "AWS IAM",
                    "event_type": event.event_type,
                    "details": event.description
                }),
                confidence=95,
                is_simulated=event.is_simulated,
                is_demo=event_is_demo,
                status="Open",
                timestamp=datetime.utcnow()
            )
            db.add(det)
            db.flush()
            generated_results.append(det)

    # -------------------------------------------------------------
    # M06 Threat Intelligence IOC Matching (IP, Domain, URL, Hash)
    # -------------------------------------------------------------
    from backend.app.core.threat_intel.service import match_event_against_threat_intel

    ioc_matches = match_event_against_threat_intel(db, event)
    if ioc_matches:
        ti_rule = _get_enabled_org_rule(db, event.organization_id, "MALICIOUS_IP_MATCH")
        if ti_rule:
            for ind in ioc_matches:
                det, _ = upsert_detection_result(
                    db,
                    organization_id=event.organization_id,
                    is_demo=event_is_demo,
                    rule=ti_rule,
                    title=f"Threat Intel Match ({ind.indicator_type}): {ind.indicator_value}",
                    description=f"Matched {ind.reputation_tier} IOC from {ind.source} (confidence {ind.confidence}/100): {ind.score_explanation or ind.threat_type}",
                    evidence={
                        "indicator_id": ind.id,
                        "indicator_type": ind.indicator_type,
                        "indicator_value": ind.indicator_value,
                        "reputation_tier": ind.reputation_tier,
                        "source": ind.source,
                        "event_id": event.id,
                    },
                    confidence=ind.confidence,
                    dedup_key=f"M06_IOC:{ind.indicator_type}:{ind.indicator_value}:{event.asset_id or 'org'}",
                    related_asset_id=event.asset_id,
                    related_ip=ind.indicator_value if ind.indicator_type in ("IPv4", "IPv6") else event.source_ip,
                    is_simulated=event.is_simulated,
                )
                generated_results.append(det)

    # -------------------------------------------------------------
    # Imported Sigma Rules (rule_source == "sigma")
    # -------------------------------------------------------------
    sigma_rules = db.query(DetectionRule).filter(
        DetectionRule.organization_id == event.organization_id,
        DetectionRule.rule_source == "sigma",
        DetectionRule.is_enabled == True,
    ).all()
    if sigma_rules:
        event_attrs = {
            "event_type": event.event_type,
            "external_event_id": event.external_event_id,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "destination_port": event.destination_port,
            "source_channel": event.source_channel,
            "title": event.title,
            "description": event.description,
        }
        for s_rule in sigma_rules:
            if evaluate_sigma_rule_against_event(s_rule.parameters_json or "{}", event_attrs):
                det, _ = upsert_detection_result(
                    db,
                    organization_id=event.organization_id,
                    is_demo=event_is_demo,
                    rule=s_rule,
                    title=f"Sigma Match: {s_rule.name}",
                    description=f"Event '{event.title}' matched Sigma rule {s_rule.rule_code}.",
                    evidence={"event_id": event.id, "rule_code": s_rule.rule_code, "source_ip": event.source_ip},
                    confidence=85,
                    dedup_key=f"SIGMA:{s_rule.rule_code}:{event.asset_id or event.source_ip or 'org'}",
                    related_asset_id=event.asset_id,
                    related_ip=event.source_ip,
                    is_simulated=event.is_simulated,
                )
                generated_results.append(det)

    # Automatically escalate High and Critical alerts into Case Management Incidents
    for res in generated_results:
        if res.severity in ["High", "Critical"]:
            create_or_link_incident(db, res)

    db.commit()
    return generated_results


def emit_vulnerability_detection_bridge(
    db: Session,
    *,
    organization_id: str,
    is_demo: bool,
    asset_id: Optional[str],
    cve_id: str,
    severity: str,
    title: str,
    description: str,
    is_kev: bool = False,
) -> Optional[DetectionResult]:
    """
    M05 -> M07/M09 bridge: creates a deduplicated DetectionResult for newly confirmed
    Critical or CISA KEV vulnerabilities without duplicating VulnerabilityFinding rows.
    """
    if severity != "Critical" and not is_kev:
        return None
    rule = _get_enabled_org_rule(db, organization_id, "MULTI_EVENT_CORRELATION")
    if not rule:
        seed_default_detection_rules(db, organization_id)
        rule = _get_enabled_org_rule(db, organization_id, "MULTI_EVENT_CORRELATION")
    if not rule:
        return None
    det, _ = upsert_detection_result(
        db,
        organization_id=organization_id,
        is_demo=is_demo,
        rule=rule,
        title=title[:255],
        description=description,
        evidence={"source_module": "M05", "cve_id": cve_id, "is_kev": is_kev, "asset_id": asset_id},
        confidence=95 if is_kev else 90,
        dedup_key=f"m05:vuln:{organization_id}:{asset_id or 'org'}:{cve_id}",
        related_asset_id=asset_id,
        is_simulated=False,
    )
    return det

def create_or_link_incident(db: Session, detection: DetectionResult) -> Optional[Incident]:
    """
    Escalates high/critical alerts into actionable case management incidents with timeline records.
    """
    now = datetime.utcnow()
    one_hour_ago = now - timedelta(hours=1)
    
    # Check for existing open incident for same related IP or asset
    det_is_demo = bool(getattr(detection, "is_demo", False))
    existing_incident = db.query(Incident).filter(
        Incident.organization_id == detection.organization_id,
        Incident.is_demo == det_is_demo,
        Incident.status.in_(["New", "Acknowledged", "Investigating"]),
        Incident.created_at >= one_hour_ago
    )
    if detection.related_ip:
        existing_incident = existing_incident.filter(Incident.related_ip_addresses_json.like(f"%{detection.related_ip}%"))
    elif detection.related_asset_id:
        existing_incident = existing_incident.filter(Incident.related_asset_ids_json.like(f"%{detection.related_asset_id}%"))
    else:
        existing_incident = existing_incident.filter(Incident.title.like(f"%{detection.rule_name}%"))
        
    incident = existing_incident.first()

    if not incident:
        # Create brand-new Incident
        incident = Incident(
            organization_id=detection.organization_id,
            title=f"Incident: {detection.title}",
            description=f"Automated incident created from {detection.severity} alert '{detection.rule_name}'. {detection.description}",
            severity=detection.severity,
            status="New",
            related_asset_ids_json=json.dumps([detection.related_asset_id] if detection.related_asset_id else []),
            related_ip_addresses_json=json.dumps([detection.related_ip] if detection.related_ip else []),
            is_simulated=detection.is_simulated,
            is_demo=det_is_demo,
            created_at=now,
            updated_at=now
        )
        db.add(incident)
        db.flush()

        # Add Incident Timeline Entry: CREATED
        entry = IncidentTimelineEntry(
            incident_id=incident.id,
            organization_id=detection.organization_id,
            entry_type="CREATED",
            title="Incident Opened",
            description=f"Incident opened automatically from alert: {detection.title}",
            actor_type="SYSTEM",
            actor_name="Sentinel Detection Engine",
            metadata_json=detection.evidence_json,
            timestamp=now
        )
        db.add(entry)
    else:
        # Update existing incident severity if higher
        if detection.severity == "Critical" and incident.severity != "Critical":
            incident.severity = "Critical"
        if not detection.is_simulated:
            incident.is_simulated = False
        incident.updated_at = now

    # Link Detection to Incident
    inc_event = IncidentEvent(
        incident_id=incident.id,
        detection_result_id=detection.id
    )
    db.add(inc_event)

    # Add Incident Timeline Entry: DETECTION_ATTACHED
    entry_det = IncidentTimelineEntry(
        incident_id=incident.id,
        organization_id=detection.organization_id,
        entry_type="DETECTION_ATTACHED",
        title=f"Alert Attached: {detection.title}",
        description=detection.description,
        actor_type="SYSTEM",
        actor_name="Detection Engine",
        metadata_json=detection.evidence_json,
        timestamp=now
    )
    db.add(entry_det)

    # In-app notification
    send_notification(
        db=db,
        organization_id=detection.organization_id,
        title=f"Security Alert Escalated: {detection.title}",
        message=f"{detection.severity} severity alert '{detection.rule_name}' was escalated to Incident {incident.id[:8]}",
        notification_type="ALERT",
        severity=detection.severity,
        link_url=f"/incidents"
    )

    db.commit()
    return incident

def _create_correlated_group_if_new(
    db: Session,
    *,
    org_id: str,
    is_demo: bool,
    rule_code: str,
    title: str,
    description: str,
    severity: str,
    confidence: int,
    t_start: datetime,
    t_end: datetime,
    event_ids: List[str],
    asset_ids: List[str],
    ip_addresses: List[str],
    explanation: str,
) -> Optional[CorrelatedEventGroup]:
    anchor_id = event_ids[0] if event_ids else ""
    existing = (
        db.query(CorrelatedEventGroup)
        .filter(
            CorrelatedEventGroup.organization_id == org_id,
            CorrelatedEventGroup.is_demo == is_demo,
            CorrelatedEventGroup.rule_code == rule_code,
            CorrelatedEventGroup.event_ids_json.like(f"%{anchor_id}%"),
        )
        .first()
    )
    if existing:
        return None
    group = CorrelatedEventGroup(
        organization_id=org_id,
        rule_code=rule_code,
        title=title[:255],
        description=description,
        severity=severity,
        confidence=confidence,
        time_window_start=t_start,
        time_window_end=t_end,
        event_ids_json=json.dumps(event_ids),
        asset_ids_json=json.dumps([a for a in asset_ids if a]),
        ip_addresses_json=json.dumps([ip for ip in ip_addresses if ip]),
        explanation=explanation,
        status="Active",
        is_demo=is_demo,
        created_at=datetime.utcnow(),
    )
    db.add(group)
    db.flush()
    return group


def run_event_correlation(
    db: Session,
    org_id: str,
    time_window_seconds: int = 900,
    is_demo: bool = False,
) -> List[CorrelatedEventGroup]:
    """
    Multi-Stage Event Correlation Engine across 5 bounded patterns:
    1. BRUTE_FORCE_THEN_C2
    2. PORT_SCAN_THEN_AUTH_FAILURE
    3. UNAUTHORIZED_DEVICE_THEN_AUTH_FAILURE
    4. PRIVILEGE_ESCALATION_SEQUENCE
    5. MULTI_SOURCE_SECURITY_CORRELATION
    """
    now = datetime.utcnow()
    window_start = now - timedelta(seconds=time_window_seconds)
    delta = timedelta(seconds=time_window_seconds)
    created_groups: List[CorrelatedEventGroup] = []

    base_events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.organization_id == org_id,
            SecurityEvent.is_demo == is_demo,
            SecurityEvent.timestamp >= window_start,
        )
        .order_by(SecurityEvent.timestamp.asc())
        .limit(1000)
        .all()
    )

    auth_fails = [e for e in base_events if e.event_type in ("auth_failure", "failed_login")]
    outbounds = [e for e in base_events if e.event_type == "outbound_conn"]
    port_scans = [e for e in base_events if e.event_type == "port_scan"]
    lan_events = [e for e in base_events if e.event_type == "lan_device"]
    priv_events = [e for e in base_events if e.event_type in ("privilege_assigned", "privilege_escalation")]
    cloud_or_malware = [
        e for e in base_events
        if (e.event_type or "").startswith("aws_") or e.event_type in ("malware_detection", "defender_disabled")
    ]

    # 1. BRUTE_FORCE_THEN_C2
    for af in auth_fails:
        if not af.asset_id:
            continue
        for ob in outbounds:
            if ob.asset_id == af.asset_id and af.timestamp <= ob.timestamp <= af.timestamp + delta:
                grp = _create_correlated_group_if_new(
                    db,
                    org_id=org_id,
                    is_demo=is_demo,
                    rule_code="MULTI_EVENT_CORRELATION",
                    title="Correlated Attack Progression: Authentication Burst followed by Outbound Connection",
                    description=f"Host '{af.asset_id}' experienced failed logins from {af.source_ip} followed by outbound connection to {ob.destination_ip}:{ob.destination_port}.",
                    severity="Critical",
                    confidence=92,
                    t_start=af.timestamp,
                    t_end=ob.timestamp,
                    event_ids=[af.id, ob.id],
                    asset_ids=[af.asset_id],
                    ip_addresses=[af.source_ip, ob.destination_ip],
                    explanation="Failed authentication followed by outbound connection on the same asset within the correlation window indicates possible credential compromise and C2 beaconing.",
                )
                if grp:
                    created_groups.append(grp)
                break

    # 2. PORT_SCAN_THEN_AUTH_FAILURE
    for ps in port_scans:
        for af in auth_fails:
            same_actor = (ps.source_ip and af.source_ip and ps.source_ip == af.source_ip) or (ps.asset_id and af.asset_id and ps.asset_id == af.asset_id)
            if same_actor and ps.timestamp <= af.timestamp <= ps.timestamp + delta:
                grp = _create_correlated_group_if_new(
                    db,
                    org_id=org_id,
                    is_demo=is_demo,
                    rule_code="PORT_SCAN_THEN_AUTH_FAILURE",
                    title="Reconnaissance to Access: Port Scan followed by Authentication Failures",
                    description=f"Port scan from {ps.source_ip or 'unknown'} preceded authentication failures within {time_window_seconds}s.",
                    severity="High",
                    confidence=88,
                    t_start=ps.timestamp,
                    t_end=af.timestamp,
                    event_ids=[ps.id, af.id],
                    asset_ids=[ps.asset_id, af.asset_id],
                    ip_addresses=[ps.source_ip, af.source_ip],
                    explanation="Sequential port scanning followed by authentication failures from the same source IP or targeting the same asset suggests active lateral/initial-access probing.",
                )
                if grp:
                    created_groups.append(grp)
                break

    # 3. UNAUTHORIZED_DEVICE_THEN_AUTH_FAILURE
    for ld in lan_events:
        for af in auth_fails:
            if ld.timestamp <= af.timestamp <= ld.timestamp + delta:
                grp = _create_correlated_group_if_new(
                    db,
                    org_id=org_id,
                    is_demo=is_demo,
                    rule_code="UNAUTHORIZED_DEVICE_THEN_AUTH_FAILURE",
                    title="Rogue LAN Device followed by Authentication Failures",
                    description=f"New LAN device event ({ld.source_ip or 'unknown'}) followed by failed authentication attempts.",
                    severity="High",
                    confidence=85,
                    t_start=ld.timestamp,
                    t_end=af.timestamp,
                    event_ids=[ld.id, af.id],
                    asset_ids=[ld.asset_id, af.asset_id],
                    ip_addresses=[ld.source_ip, af.source_ip],
                    explanation="Appearance of an unrecognized LAN device shortly before authentication failures indicates potential rogue physical/Wi-Fi access attempt.",
                )
                if grp:
                    created_groups.append(grp)
                break

    # 4. PRIVILEGE_ESCALATION_SEQUENCE
    priv_by_asset: Dict[str, List[SecurityEvent]] = {}
    for pe in priv_events:
        key = pe.asset_id or "org"
        priv_by_asset.setdefault(key, []).append(pe)
    for asset_key, plist in priv_by_asset.items():
        if len(plist) >= 2 and plist[-1].timestamp <= plist[0].timestamp + delta:
            grp = _create_correlated_group_if_new(
                db,
                org_id=org_id,
                is_demo=is_demo,
                rule_code="PRIVILEGE_ESCALATION_SEQUENCE",
                title="Repeated Privilege Escalation Sequence on Endpoint",
                description=f"Observed {len(plist)} privilege escalation events on asset '{asset_key}' within {time_window_seconds}s.",
                severity="High",
                confidence=87,
                t_start=plist[0].timestamp,
                t_end=plist[-1].timestamp,
                event_ids=[p.id for p in plist[:10]],
                asset_ids=[asset_key] if asset_key != "org" else [],
                ip_addresses=[],
                explanation="Multiple privilege escalation indicators on the same endpoint within a short window indicate sustained elevation attempts.",
            )
            if grp:
                created_groups.append(grp)

    # 5. MULTI_SOURCE_SECURITY_CORRELATION
    if cloud_or_malware and (auth_fails or outbounds):
        anchor_a = (auth_fails or outbounds)[0]
        anchor_b = cloud_or_malware[0]
        t_min = min(anchor_a.timestamp, anchor_b.timestamp)
        t_max = max(anchor_a.timestamp, anchor_b.timestamp)
        if t_max <= t_min + delta:
            grp = _create_correlated_group_if_new(
                db,
                org_id=org_id,
                is_demo=is_demo,
                rule_code="MULTI_SOURCE_SECURITY_CORRELATION",
                title="Multi-Source Correlation: Endpoint/Network + Cloud/Malware Signal",
                description=f"Correlated {anchor_a.event_type} with {anchor_b.event_type} across security telemetry sources.",
                severity="Critical",
                confidence=90,
                t_start=t_min,
                t_end=t_max,
                event_ids=[anchor_a.id, anchor_b.id],
                asset_ids=[anchor_a.asset_id, anchor_b.asset_id],
                ip_addresses=[anchor_a.source_ip, anchor_b.source_ip],
                explanation="Concurrent high-risk signals across distinct telemetry domains (endpoint/network and cloud/malware) suggest coordinated compromise.",
            )
            if grp:
                created_groups.append(grp)

    db.commit()
    return created_groups
