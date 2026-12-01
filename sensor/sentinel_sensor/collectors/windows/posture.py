"""Read-only Windows 11 host security posture collector (standard user safe)."""
import ctypes
import platform
import subprocess
from typing import Any, Dict, List, Optional, Tuple

import psutil

from sentinel_sensor.collectors.base import SENSOR_VERSION, utc_now_iso
from sentinel_sensor.collectors.network import collect_network_interfaces
from sentinel_sensor.collectors.windows.parsers import (
    parse_bitlocker_output,
    parse_defender_output,
    parse_firewall_output,
    parse_installed_software_output,
    parse_listening_ports,
    parse_local_admins_output,
    parse_rdp_output,
    parse_smb1_output,
    parse_windows_update_output,
)


def _run_cmd(cmd: List[str], timeout: int = 12) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return -1, "", str(exc)


def _run_powershell(ps_script: str, timeout: int = 12) -> Tuple[int, str, str]:
    return _run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script], timeout=timeout)


def _is_windows_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin() != 0)
    except Exception:
        return False


def _collect_listening_sockets() -> List[Dict[str, Any]]:
    ports: List[Dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if getattr(c, "status", "") != "LISTEN" or not c.laddr:
                continue
            proc_name = "unknown"
            if c.pid:
                try:
                    proc_name = psutil.Process(c.pid).name()
                except psutil.AccessDenied:
                    proc_name = "requires administrator"
                except psutil.NoSuchProcess:
                    proc_name = "exited"
            elif c.pid == 0:
                proc_name = "System Idle"
            ports.append({
                "ip": c.laddr.ip,
                "port": c.laddr.port,
                "protocol": "TCP",
                "pid": c.pid,
                "process_name": proc_name,
            })
    except psutil.AccessDenied:
        return []
    return ports


def collect_windows_posture(
    permissions: Optional[Dict[str, Any]] = None,
    cached_software: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute read-only Windows 11 posture checks and normalize all findings."""
    perms = permissions or {}
    collected_at = utc_now_iso()
    findings: List[Dict[str, Any]] = []
    capabilities: Dict[str, str] = {"host_posture": "Available"}

    rc_def, out_def, err_def = _run_powershell(
        "Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, "
        "BehaviorMonitorEnabled, AntivirusSignatureAge, AntivirusSignatureLastUpdated, QuickScanAge | ConvertTo-Json -Compress"
    )
    defender, cap_def, f_def = parse_defender_output(rc_def, out_def, err_def)
    capabilities["defender"] = cap_def
    findings.extend(f_def)

    rc_fw, out_fw, err_fw = _run_powershell(
        "Get-NetFirewallProfile | ForEach-Object { @{Name=$_.Name; Enabled=[bool]$_.Enabled; "
        "DefaultInboundAction=$_.DefaultInboundAction.ToString(); DefaultOutboundAction=$_.DefaultOutboundAction.ToString()} } | ConvertTo-Json -Compress"
    )
    firewall, cap_fw, f_fw = parse_firewall_output(rc_fw, out_fw, err_fw)
    capabilities["firewall"] = cap_fw
    findings.extend(f_fw)

    rc_bl, out_bl, err_bl = _run_cmd(["manage-bde", "-status"], timeout=10)
    bitlocker, cap_bl, f_bl = parse_bitlocker_output(rc_bl, out_bl, err_bl)
    capabilities["bitlocker"] = cap_bl
    findings.extend(f_bl)

    rc_wu, out_wu, err_wu = _run_powershell(
        '$svc = Get-Service wuauserv -ErrorAction SilentlyContinue; '
        '$reboot = Test-Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired"; '
        '$hf = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID, Description, '
        '@{N="InstalledOnIso";E={if($_.InstalledOn){$_.InstalledOn.ToString("yyyy-MM-dd")}else{""}}}); '
        '@{service_status=[string]$svc.Status; reboot_pending=$reboot; recent_hotfixes=$hf} | ConvertTo-Json -Depth 4 -Compress'
    )
    win_update, cap_wu, f_wu = parse_windows_update_output(rc_wu, out_wu, err_wu)
    capabilities["windows_update"] = cap_wu
    findings.extend(f_wu)

    rc_adm, out_adm, err_adm = _run_powershell(
        '@(Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass, PrincipalSource) | ConvertTo-Json -Compress'
    )
    local_admins, cap_adm, f_adm = parse_local_admins_output(rc_adm, out_adm, err_adm)
    capabilities["local_admins"] = cap_adm
    findings.extend(f_adm)

    rc_rdp, out_rdp, err_rdp = _run_powershell(
        'Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" -Name fDenyTSConnections | '
        'Select-Object fDenyTSConnections | ConvertTo-Json -Compress'
    )
    rc_nla, out_nla, err_nla = _run_powershell(
        'Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name UserAuthentication | '
        'Select-Object UserAuthentication | ConvertTo-Json -Compress'
    )
    rdp, cap_rdp, f_rdp = parse_rdp_output(rc_rdp, out_rdp, err_rdp, rc_nla, out_nla, err_nla)
    capabilities["rdp"] = cap_rdp
    findings.extend(f_rdp)

    rc_smb, out_smb, err_smb = _run_powershell(
        'Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol | ConvertTo-Json -Compress'
    )
    smb1, cap_smb, f_smb = parse_smb1_output(rc_smb, out_smb, err_smb)
    capabilities["smb1"] = cap_smb
    findings.extend(f_smb)

    listening_ports: List[Dict[str, Any]] = []
    if perms.get("collect_ports", True):
        ports, cap_ports, f_ports = parse_listening_ports(_collect_listening_sockets())
        listening_ports = ports
        capabilities["listening_ports"] = cap_ports
        findings.extend(f_ports)
    else:
        capabilities["listening_ports"] = "Disabled by policy"

    installed_software: List[Dict[str, Any]] = []
    if perms.get("collect_software", True):
        if cached_software is not None:
            installed_software = cached_software
            capabilities["installed_software"] = "Available"
            findings.append(
                parse_installed_software_output(0, "[]", "")[2][0]
                | {
                    "title": f"Installed Software Inventory Collected ({len(cached_software)} apps)",
                    "evidence": f"Cached {len(cached_software)} unique installed software entries from Windows Uninstall registry keys.",
                }
            )
        else:
            rc_sw, out_sw, err_sw = _run_powershell(
                '@(Get-ItemProperty "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*",'
                '"HKLM:\\Software\\Wow6432Node\\Windows\\CurrentVersion\\Uninstall\\*",'
                '"HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" -ErrorAction SilentlyContinue | '
                'Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate) | ConvertTo-Json -Compress',
                timeout=15,
            )
            sw_list, cap_sw, f_sw = parse_installed_software_output(rc_sw, out_sw, err_sw)
            installed_software = sw_list
            capabilities["installed_software"] = cap_sw
            findings.extend(f_sw)
    else:
        capabilities["installed_software"] = "Disabled by policy"

    net_info = collect_network_interfaces()
    for f in findings:
        f["timestamp"] = collected_at

    return {
        "sensor_version": SENSOR_VERSION,
        "os_platform": "Windows",
        "os_version": f"{platform.system()} {platform.release()} ({platform.version()})",
        "is_elevated": _is_windows_admin(),
        "collected_at": collected_at,
        "private_ips": net_info.get("private_ips", []),
        "mac_addresses": net_info.get("mac_addresses", []),
        "defender": defender,
        "firewall": firewall,
        "bitlocker": bitlocker,
        "windows_update": win_update,
        "local_admins": local_admins,
        "rdp": rdp,
        "smb1": smb1,
        "listening_ports": listening_ports,
        "installed_software": installed_software,
        "capabilities": capabilities,
        "findings": findings,
    }
