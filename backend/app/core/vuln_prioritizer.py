"""Phase 4 (M05): Deterministic vulnerability prioritization & exposure scoring."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

CVSS_DISCLAIMER = (
    "CVSS indicates inherent severity, not confirmed exploitability on this host."
)


@dataclass
class PriorityResult:
    priority_score: float
    priority_rank: str  # P1 | P2 | P3 | P4
    severity: str
    exposure_level: str
    rationale: str


def determine_exposure_level(
    product_key: str,
    listening_ports: list[dict],
    lan_open_ports: list[int],
) -> str:
    """Correlate component against M02 host listening sockets and M04 LAN open ports."""
    # Service-specific exposure rules
    pk = product_key.lower()
    service_port_hints: dict[str, set[int]] = {
        "redis:redis": {6379},
        "postgresql:postgresql": {5432},
        "microsoft:sql_server": {1433, 1434},
        "openbsd:openssh": {22},
        "f5:nginx": {80, 443, 8080, 8443},
        "apache:http_server": {80, 443, 8080, 8443},
        "docker:docker_desktop": {2375, 2376},
        "config:smb": {139, 445},
        "config:rdp": {3389},
        "config:http": {80, 8080},
        "config:telnet": {23},
    }
    hint_ports = service_port_hints.get(pk, set())

    external_bind = False
    local_bind = False
    for sock in listening_ports:
        try:
            port = int(sock.get("port") or sock.get("local_port") or 0)
        except (TypeError, ValueError):
            continue
        addr = str(sock.get("address") or sock.get("local_address") or "").strip()
        proc = str(sock.get("process_name") or sock.get("process") or "").lower()
        matches_service = (port in hint_ports) or any(tok in proc for tok in pk.split(":") if len(tok) > 2)
        if not matches_service and not pk.startswith("config:"):
            continue
        if addr in {"0.0.0.0", "::", "*"}:
            external_bind = True
        elif addr in {"127.0.0.1", "::1", "localhost"}:
            local_bind = True
        elif addr:
            external_bind = True

    if any(p in hint_ports for p in lan_open_ports):
        return "LAN_EXPOSED"
    if external_bind:
        return "HOST_EXTERNAL"
    if local_bind:
        return "LOCAL_ONLY"
    return "NOT_NETWORK_FACING"


def compute_priority(
    *,
    is_kev: bool,
    cvss_score: Optional[float],
    severity: str,
    exposure_level: str,
    match_classification: str,
    has_remediation: bool,
) -> PriorityResult:
    """
    Deterministic prioritization order:
    1. CISA KEV status (+400)
    2. CVSS / severity baseline (0..100)
    3. Network/host exposure (+50 HOST_EXTERNAL/LAN_EXPOSED, +15 LOCAL_ONLY)
    4. Match confidence (+40 CONFIRMED, +20 PROBABLE, -60 POSSIBLE_FALSE_POSITIVE, -120 INSUFFICIENT_EVIDENCE)
    5. Remediation availability (+10)
    """
    sev_base = {
        "Critical": 95.0,
        "High": 78.0,
        "Medium": 52.0,
        "Low": 25.0,
        "Informational": 5.0,
    }.get(severity, 45.0)
    cvss_component = (cvss_score * 10.0) if cvss_score is not None else sev_base

    kev_bonus = 400.0 if is_kev else 0.0
    exposure_bonus = {
        "LAN_EXPOSED": 50.0,
        "HOST_EXTERNAL": 45.0,
        "LOCAL_ONLY": 15.0,
        "NOT_NETWORK_FACING": 0.0,
    }.get(exposure_level, 0.0)

    confidence_adj = {
        "CONFIRMED": 40.0,
        "PROBABLE": 20.0,
        "POSSIBLE_FALSE_POSITIVE": -60.0,
        "INSUFFICIENT_EVIDENCE": -120.0,
    }.get(match_classification, 0.0)

    remed_bonus = 10.0 if has_remediation else 0.0

    score = round(max(0.0, kev_bonus + cvss_component + exposure_bonus + confidence_adj + remed_bonus), 2)

    # Rank assignment
    if is_kev and match_classification in {"CONFIRMED", "PROBABLE"}:
        rank = "P1"
    elif (cvss_score is not None and cvss_score >= 9.0 or severity == "Critical") and match_classification in {"CONFIRMED", "PROBABLE"}:
        rank = "P1"
    elif (cvss_score is not None and cvss_score >= 7.0 or severity == "High") and match_classification in {"CONFIRMED", "PROBABLE"}:
        rank = "P2"
    elif match_classification in {"POSSIBLE_FALSE_POSITIVE", "INSUFFICIENT_EVIDENCE"} or severity in {"Low", "Informational"}:
        rank = "P4"
    else:
        rank = "P3"

    rationale = (
        f"KEV={'Yes' if is_kev else 'No'}, CVSS={cvss_score if cvss_score is not None else 'N/A'} ({severity}), "
        f"Exposure={exposure_level}, Confidence={match_classification}. {CVSS_DISCLAIMER}"
    )

    return PriorityResult(
        priority_score=score,
        priority_rank=rank,
        severity=severity,
        exposure_level=exposure_level,
        rationale=rationale,
    )
