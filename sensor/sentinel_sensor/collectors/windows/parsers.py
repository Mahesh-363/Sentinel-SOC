"""Pure, unit-testable parsers for read-only Windows 11 host security checks."""
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from sentinel_sensor.collectors.base import make_finding

_SENSITIVE_NETWORK_PORTS: Dict[int, Tuple[str, str]] = {
    21: ("FTP", "High"),
    23: ("Telnet", "Critical"),
    445: ("SMB", "Medium"),
    1433: ("SQL Server", "Medium"),
    3306: ("MySQL", "Medium"),
    3389: ("RDP", "Medium"),
    5985: ("WinRM HTTP", "Medium"),
    5986: ("WinRM HTTPS", "Low"),
    6379: ("Redis", "High"),
}


def is_access_denied_output(rc: int, stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}".lower()
    if rc in (5, 2147749891, -2147217405):
        return True
    markers = ("access is denied", "access was denied", "access denied", "permissiondenied", "0x80041003", "requires elevation")
    return any(m in combined for m in markers)


def _parse_powershell_json(stdout: str) -> Any:
    cleaned = (stdout or "").strip()
    if not cleaned:
        return None
    return json.loads(cleaned)


def _parse_ms_json_date(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = re.search(r"/Date\((\d+)\)/", value)
    if match:
        ms = int(match.group(1))
        return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    return value


def parse_defender_output(rc: int, stdout: str, stderr: str) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    if is_access_denied_output(rc, stdout, stderr):
        msg = "Windows Defender status requires administrator privileges on this host."
        return {"status": "requires administrator"}, "requires administrator", [
            make_finding("win-defender-access", "windows_defender", "Windows Defender Check Requires Administrator", "Informational", "requires_admin", msg, "Run an elevated read-only check or verify Microsoft Defender status in Windows Security.")
        ]
    try:
        raw = _parse_powershell_json(stdout)
        if not isinstance(raw, dict):
            raise ValueError("Empty Defender status payload")
    except Exception as exc:
        err = f"Unable to parse Defender output: {stderr.strip() or exc}"
        return {"status": "unavailable", "error": err}, "Unavailable", [
            make_finding("win-defender-error", "windows_defender", "Windows Defender Check Unavailable", "Low", "open", err, "Confirm Microsoft Defender service (WinDefend) is installed and accessible.")
        ]

    sig_age = raw.get("AntivirusSignatureAge")
    rtp = bool(raw.get("RealTimeProtectionEnabled"))
    av_on = bool(raw.get("AntivirusEnabled"))
    result = {
        "status": "Enabled" if (av_on and rtp) else "Disabled",
        "am_service_enabled": bool(raw.get("AMServiceEnabled")),
        "antivirus_enabled": av_on,
        "realtime_protection_enabled": rtp,
        "behavior_monitor_enabled": bool(raw.get("BehaviorMonitorEnabled")),
        "signature_age_days": sig_age,
        "signature_last_updated": _parse_ms_json_date(raw.get("AntivirusSignatureLastUpdated")),
        "quick_scan_age_days": raw.get("QuickScanAge"),
    }
    findings: List[Dict[str, Any]] = []
    if not (av_on and rtp):
        findings.append(make_finding(
            "win-defender-disabled", "windows_defender",
            "Microsoft Defender Real-Time Protection Disabled", "Critical", "open",
            f"AntivirusEnabled={av_on}, RealTimeProtectionEnabled={rtp}",
            "Enable Microsoft Defender Real-Time Protection in Windows Security -> Virus & threat protection."
        ))
    else:
        findings.append(make_finding(
            "win-defender-enabled", "windows_defender",
            "Microsoft Defender Real-Time Protection Active", "Informational", "pass",
            f"AMService={result['am_service_enabled']}, RealTimeProtection={rtp}, SignatureAgeDays={sig_age}",
            "Keep Microsoft Defender Real-Time Protection and automatic definition updates enabled."
        ))
    if isinstance(sig_age, int) and sig_age > 7:
        findings.append(make_finding(
            "win-defender-stale-sigs", "windows_defender",
            "Microsoft Defender Signatures Outdated", "Medium", "open",
            f"AntivirusSignatureAge={sig_age} days (threshold: 7 days)",
            "Update Microsoft Defender security intelligence definitions via Windows Security or Update-MpSignature."
        ))
    return result, "Available", findings


def parse_firewall_output(rc: int, stdout: str, stderr: str) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    if is_access_denied_output(rc, stdout, stderr):
        return {"status": "requires administrator", "profiles": []}, "requires administrator", [
            make_finding("win-firewall-access", "windows_firewall", "Windows Firewall Check Requires Administrator", "Informational", "requires_admin", "Access denied checking firewall profiles.", "Verify Windows Defender Firewall profiles in Windows Security.")
        ]
    try:
        raw = _parse_powershell_json(stdout)
        items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        if not items:
            raise ValueError("No firewall profiles returned")
    except Exception as exc:
        err = f"Unable to parse Firewall profiles: {stderr.strip() or exc}"
        return {"status": "unavailable", "profiles": [], "error": err}, "Unavailable", [
            make_finding("win-firewall-error", "windows_firewall", "Windows Firewall Check Unavailable", "Low", "open", err, "Inspect Windows Defender Firewall service health.")
        ]

    profiles = []
    disabled_names = []
    for item in items:
        enabled = bool(item.get("Enabled"))
        name = str(item.get("Name", "Unknown"))
        if not enabled:
            disabled_names.append(name)
        profiles.append({
            "name": name,
            "enabled": enabled,
            "default_inbound": str(item.get("DefaultInboundAction", "Unknown")),
            "default_outbound": str(item.get("DefaultOutboundAction", "Unknown")),
        })

    if disabled_names:
        finding = make_finding(
            "win-firewall-disabled", "windows_firewall",
            f"Windows Firewall Disabled on {', '.join(disabled_names)}", "High", "open",
            f"Disabled profiles: {', '.join(disabled_names)}; All profiles: {json.dumps(profiles)}",
            "Re-enable Windows Defender Firewall across Domain, Private, and Public profiles."
        )
    else:
        finding = make_finding(
            "win-firewall-enabled", "windows_firewall",
            "All Windows Firewall Profiles Enabled", "Informational", "pass",
            ", ".join(f"{p['name']}=Enabled({p['default_inbound']})" for p in profiles),
            "Keep inbound connections blocked by default unless explicitly required."
        )
    return {"status": "All Enabled" if not disabled_names else f"Disabled: {', '.join(disabled_names)}", "profiles": profiles}, "Available", [finding]


def parse_bitlocker_output(rc: int, stdout: str, stderr: str) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    if is_access_denied_output(rc, stdout, stderr):
        return {"status": "requires administrator", "volumes": []}, "requires administrator", [
            make_finding(
                "win-bitlocker-requires-admin", "bitlocker",
                "BitLocker Status Requires Administrator", "Informational", "requires_admin",
                "Read-only BitLocker check returned Access Denied under standard user context (requires administrator).",
                "Run a manual BitLocker check in Windows Settings (Device encryption) or elevated terminal without elevating sensor service."
            )
        ]
    try:
        raw = _parse_powershell_json(stdout)
        vols = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    except Exception:
        vols = []
    if not vols:
        return {"status": "unavailable", "volumes": []}, "Unavailable", [
            make_finding("win-bitlocker-unavailable", "bitlocker", "BitLocker Volume Info Unavailable", "Informational", "open", "No BitLocker volume JSON returned.", "Verify BitLocker/Device Encryption support for your Windows edition.")
        ]
    unencrypted = [v.get("MountPoint") for v in vols if str(v.get("VolumeStatus", "")).lower() != "fullyencrypted" and v.get("ProtectionStatus") != 1]
    if unencrypted:
        f = make_finding("win-bitlocker-off", "bitlocker", f"BitLocker Protection Inactive on {', '.join(map(str, unencrypted))}", "High", "open", json.dumps(vols), "Enable BitLocker or Device Encryption on system and fixed data volumes.")
    else:
        f = make_finding("win-bitlocker-on", "bitlocker", "BitLocker Drive Encryption Active", "Informational", "pass", json.dumps(vols), "Store BitLocker recovery keys securely offline or in your account.")
    return {"status": "Encrypted" if not unencrypted else "Unencrypted", "volumes": vols}, "Available", [f]


def parse_windows_update_output(rc: int, stdout: str, stderr: str) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    try:
        raw = _parse_powershell_json(stdout)
        if not isinstance(raw, dict):
            raise ValueError("Invalid Windows Update JSON")
    except Exception as exc:
        err = f"Unable to inspect Windows Update state: {stderr.strip() or exc}"
        return {"status": "unavailable", "error": err}, "Unavailable", [
            make_finding("win-update-error", "windows_update", "Windows Update State Unavailable", "Low", "open", err, "Verify Windows Update (wuauserv) and HotFix WMI availability.")
        ]

    reboot_pending = bool(raw.get("reboot_pending"))
    hotfixes = raw.get("recent_hotfixes") or []
    if isinstance(hotfixes, dict):
        hotfixes = [hotfixes]
    latest_kb = hotfixes[0].get("HotFixID") if hotfixes else None
    latest_date = hotfixes[0].get("InstalledOnIso") if hotfixes else None
    result = {
        "status": "Reboot Pending" if reboot_pending else ("Up to Date Telemetry" if latest_kb else "Unknown"),
        "service_status": raw.get("service_status", "Unknown"),
        "reboot_pending": reboot_pending,
        "latest_hotfix_id": latest_kb,
        "latest_hotfix_date": latest_date,
        "recent_hotfixes": hotfixes,
    }
    findings: List[Dict[str, Any]] = []
    if reboot_pending:
        findings.append(make_finding("win-update-reboot", "windows_update", "Windows Update Reboot Pending", "Medium", "open", f"RebootRequired registry key present; Latest KB={latest_kb} ({latest_date})", "Restart Windows to finish applying pending security updates."))
    else:
        findings.append(make_finding("win-update-status", "windows_update", "Windows Update Telemetry Collected", "Informational", "pass", f"Service={result['service_status']}, LatestHotFix={latest_kb or 'None'} ({latest_date or 'N/A'}), RebootPending=False", "Keep Windows Update enabled for monthly cumulative security patches."))
    return result, "Available", findings


def parse_local_admins_output(rc: int, stdout: str, stderr: str) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    if is_access_denied_output(rc, stdout, stderr):
        return {"status": "requires administrator", "members": []}, "requires administrator", [
            make_finding("win-admins-access", "local_admins", "Local Administrators Check Requires Administrator", "Informational", "requires_admin", "Access denied reading local Administrators group.", "Review Administrators group membership manually in lusrmgr.msc or net localgroup Administrators.")
        ]
    try:
        raw = _parse_powershell_json(stdout)
        items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    except Exception as exc:
        err = f"Unable to parse local administrators: {stderr.strip() or exc}"
        return {"status": "unavailable", "members": [], "error": err}, "Unavailable", [
            make_finding("win-admins-error", "local_admins", "Local Administrators Check Unavailable", "Low", "open", err, "Inspect local Administrators membership manually.")
        ]
    members = [{"name": m.get("Name"), "object_class": m.get("ObjectClass"), "source": str(m.get("PrincipalSource"))} for m in items]
    names = [str(m["name"]) for m in members if m.get("name")]
    if len(names) > 2:
        finding = make_finding("win-admins-excess", "local_admins", f"{len(names)} Local Administrator Accounts Present", "Low", "open", f"Members: {', '.join(names)}", "Remove unnecessary accounts from the local Administrators group to maintain least privilege.")
    else:
        finding = make_finding("win-admins-ok", "local_admins", "Local Administrators Account Count Reviewed", "Informational", "pass", f"Members ({len(names)}): {', '.join(names) or 'None'}", "Use a standard user account for daily browsing and reserve admin accounts for administrative changes.")
    return {"status": f"{len(names)} member(s)", "members": members}, "Available", [finding]


def parse_rdp_output(rc_rdp: int, out_rdp: str, err_rdp: str, rc_nla: int, out_nla: str, err_nla: str) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    if is_access_denied_output(rc_rdp, out_rdp, err_rdp):
        return {"status": "requires administrator"}, "requires administrator", [
            make_finding("win-rdp-access", "rdp_exposure", "RDP Configuration Check Requires Administrator", "Informational", "requires_admin", "Registry access denied checking Terminal Server settings.", "Check Settings -> System -> Remote Desktop manually.")
        ]
    try:
        rdp_json = _parse_powershell_json(out_rdp)
        deny_ts = int(rdp_json["fDenyTSConnections"])
        rdp_enabled = deny_ts == 0
    except Exception as exc:
        err = f"Unable to read RDP state: {err_rdp.strip() or exc}"
        return {"status": "unavailable", "error": err}, "Unavailable", [
            make_finding("win-rdp-error", "rdp_exposure", "RDP State Unavailable", "Low", "open", err, "Inspect HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server manually.")
        ]

    nla_enabled = None
    if rc_nla == 0 and out_nla.strip():
        try:
            nla_enabled = int(_parse_powershell_json(out_nla)["UserAuthentication"]) == 1
        except Exception:
            nla_enabled = None

    if rdp_enabled and nla_enabled is False:
        f = make_finding("win-rdp-no-nla", "rdp_exposure", "Remote Desktop Enabled Without NLA", "High", "open", "fDenyTSConnections=0 and UserAuthentication=0", "Enable Network Level Authentication (UserAuthentication=1) or disable Remote Desktop if unneeded.")
    elif rdp_enabled:
        f = make_finding("win-rdp-enabled", "rdp_exposure", "Remote Desktop (RDP) Enabled", "Low", "open", f"fDenyTSConnections=0, NLA_Enabled={nla_enabled}", "Disable Remote Desktop if unused, or restrict TCP 3389 to trusted VPN/LAN subnets.")
    else:
        f = make_finding("win-rdp-disabled", "rdp_exposure", "Remote Desktop (RDP) Disabled", "Informational", "pass", f"fDenyTSConnections=1, NLA_Enabled={nla_enabled}", "Keep Remote Desktop disabled unless explicitly needed.")
    return {"status": "Enabled" if rdp_enabled else "Disabled", "rdp_enabled": rdp_enabled, "nla_enabled": nla_enabled}, "Available", [f]


def parse_smb1_output(rc: int, stdout: str, stderr: str) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    if is_access_denied_output(rc, stdout, stderr):
        return {"status": "requires administrator"}, "requires administrator", [
            make_finding("win-smb1-access", "smb1_protocol", "SMBv1 Check Requires Administrator", "Informational", "requires_admin", "Access denied reading SMBv1 server configuration.", "Verify SMBv1 is disabled via Optional Features or PowerShell.")
        ]
    try:
        raw = _parse_powershell_json(stdout)
        enabled = bool(raw["EnableSMB1Protocol"])
    except Exception as exc:
        err = f"Unable to parse SMBv1 configuration: {stderr.strip() or exc}"
        return {"status": "unavailable", "error": err}, "Unavailable", [
            make_finding("win-smb1-error", "smb1_protocol", "SMBv1 State Unavailable", "Low", "open", err, "Inspect Get-SmbServerConfiguration manually.")
        ]
    if enabled:
        f = make_finding("win-smb1-enabled", "smb1_protocol", "Insecure Legacy SMBv1 Protocol Enabled", "Critical", "open", "EnableSMB1Protocol=True", "Disable SMBv1 immediately (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).")
    else:
        f = make_finding("win-smb1-disabled", "smb1_protocol", "SMBv1 Protocol Disabled", "Informational", "pass", "EnableSMB1Protocol=False", "Keep legacy SMBv1 disabled.")
    return {"status": "Enabled" if enabled else "Disabled", "smb1_enabled": enabled}, "Available", [f]


def parse_listening_ports(ports: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], str, List[Dict[str, Any]]]:
    clean_ports = sorted(ports, key=lambda p: (int(p.get("port", 0)), str(p.get("ip", ""))))
    admin_masked = sum(1 for p in clean_ports if p.get("process_name") == "requires administrator")
    cap = "Partial (some PIDs require administrator)" if admin_masked else "Available"
    findings: List[Dict[str, Any]] = []
    for p in clean_ports:
        port_num = int(p.get("port", 0))
        ip = str(p.get("ip", ""))
        proc = str(p.get("process_name", "unknown"))
        is_exposed = ip in ("0.0.0.0", "::", "*") or (not ip.startswith("127.") and ip != "::1")
        if port_num in _SENSITIVE_NETWORK_PORTS and is_exposed:
            svc, sev = _SENSITIVE_NETWORK_PORTS[port_num]
            findings.append(make_finding(
                f"win-port-{port_num}-{ip}", "listening_ports",
                f"{svc} Port {port_num} Listening on {ip}", sev, "open",
                f"Bind={ip}:{port_num}, Protocol={p.get('protocol', 'TCP')}, PID={p.get('pid')}, Process={proc}",
                f"Restrict {svc} ({port_num}) to localhost or authorized firewall subnets if external access is unnecessary."
            ))
    if not findings:
        findings.append(make_finding(
            "win-ports-ok", "listening_ports", "Listening Ports Audited", "Informational", "pass",
            f"Observed {len(clean_ports)} listening sockets ({admin_masked} elevated PID process names labeled 'requires administrator').",
            "Review listening services periodically and close unneeded network listeners."
        ))
    return clean_ports, cap, findings


def parse_installed_software_output(rc: int, stdout: str, stderr: str) -> Tuple[List[Dict[str, Any]], str, List[Dict[str, Any]]]:
    try:
        raw = _parse_powershell_json(stdout)
        items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    except Exception as exc:
        err = f"Unable to parse installed software inventory: {stderr.strip() or exc}"
        return [], "Unavailable", [
            make_finding("win-software-error", "installed_software", "Software Inventory Unavailable", "Low", "open", err, "Verify HKLM/HKCU Uninstall registry keys.")
        ]
    seen = set()
    software: List[Dict[str, Any]] = []
    for item in items:
        name = str(item.get("DisplayName") or "").strip()
        if not name:
            continue
        ver = str(item.get("DisplayVersion") or "").strip() or None
        key = (name.lower(), (ver or "").lower())
        if key in seen:
            continue
        seen.add(key)
        software.append({
            "name": name,
            "version": ver,
            "publisher": str(item.get("Publisher") or "").strip() or None,
            "install_date": str(item.get("InstallDate") or "").strip() or None,
        })
    software.sort(key=lambda x: x["name"].lower())
    finding = make_finding(
        "win-software-inventory", "installed_software",
        f"Installed Software Inventory Collected ({len(software)} apps)", "Informational", "pass",
        f"Enumerated {len(software)} unique installed software entries from Windows Uninstall registry keys.",
        "Keep installed applications updated; Phase 4 matches this inventory against CVE/OSV/KEV feeds."
    )
    return software, "Available", [finding]
