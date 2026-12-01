"""Local authoritative MITRE ATT&CK technique registry for M07 Detection & Correlation."""
from typing import Dict, Optional, Tuple

# Curated subset of MITRE ATT&CK Enterprise v14/v15 technique IDs verified against Sentinel SOC rules
MITRE_TECHNIQUES: Dict[str, Tuple[str, str]] = {
    "T1110": ("Credential Access", "Brute Force"),
    "T1110.001": ("Credential Access", "Brute Force: Password Guessing"),
    "T1110.004": ("Credential Access", "Brute Force: Credential Stuffing"),
    "T1046": ("Discovery", "Network Service Discovery"),
    "T1071": ("Command and Control", "Application Layer Protocol"),
    "T1071.004": ("Command and Control", "Application Layer Protocol: DNS"),
    "T1200": ("Initial Access", "Hardware Additions"),
    "T1059": ("Execution", "Command and Scripting Interpreter"),
    "T1059.001": ("Execution", "Command and Scripting Interpreter: PowerShell"),
    "T1548": ("Privilege Escalation", "Abuse Elevation Control Mechanism"),
    "T1098": ("Persistence", "Account Manipulation"),
    "T1530": ("Collection", "Data from Cloud Storage"),
    "T1496": ("Impact", "Resource Hijacking"),
    "T1070.001": ("Defense Evasion", "Indicator Removal: Clear Windows Event Logs"),
    "T1562.001": ("Defense Evasion", "Impair Defenses: Disable or Modify Tools"),
    "T1543.003": ("Persistence", "Create or Modify System Process: Windows Service"),
    "T1190": ("Initial Access", "Exploit Public-Facing Application"),
}

RULE_CODE_TO_MITRE: Dict[str, str] = {
    "AUTH_FAILED_BURST": "T1110.001",
    "AUTH_FAILED_MULTI_ASSET": "T1110.004",
    "PORT_SCAN_ACTIVITY": "T1046",
    "MALICIOUS_IP_MATCH": "T1071",
    "UNUSUAL_OUTBOUND_CONN": "T1071",
    "NEW_UNAUTHORIZED_LAN_DEVICE": "T1200",
    "UNUSUAL_DNS_METADATA": "T1071.004",
    "SUSPICIOUS_PROCESS_ACTIVITY": "T1059",
    "PRIVILEGE_ESCALATION": "T1548",
    "AWS_RISKY_IAM_MODIFICATION": "T1098",
    "AWS_RISKY_S3_EVENT": "T1530",
    "AWS_GUARDDUTY_FINDING": "T1496",
    "MULTI_EVENT_CORRELATION": "T1110",
}


def validate_mitre_technique(technique_id: Optional[str]) -> Optional[Tuple[str, str, str]]:
    """Return (technique_id, tactic, name) if valid in local registry, else None."""
    if not technique_id:
        return None
    tid = technique_id.strip().upper()
    entry = MITRE_TECHNIQUES.get(tid)
    if not entry:
        return None
    return tid, entry[0], entry[1]


def get_mitre_for_rule_code(rule_code: str) -> Optional[Tuple[str, str, str]]:
    tid = RULE_CODE_TO_MITRE.get(rule_code)
    return validate_mitre_technique(tid)
