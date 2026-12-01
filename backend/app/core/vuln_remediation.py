"""Phase 4 (M05): Advisory-only remediation step builder with source attribution and disruptive warnings."""
from __future__ import annotations

from typing import Any, Optional


def build_software_remediation_steps(
    *,
    product_name: str,
    installed_version: Optional[str],
    fixed_version: Optional[str],
    is_kev: bool,
    kev_required_action: Optional[str],
    kev_due_date: Optional[str],
    advisory_urls: list[str],
    data_source: str,
    fork_notice: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Build traceable advisory-only remediation steps. Never fabricates commands or auto-executes."""
    steps: list[dict[str, Any]] = []

    if fork_notice:
        steps.append(
            {
                "step": 1,
                "action": f"Windows Port Notice: {fork_notice}",
                "source": data_source,
                "disruptive_warning": False,
                "advisory_url": advisory_urls[0] if advisory_urls else None,
            }
        )

    if is_kev and kev_required_action:
        due_note = f" (CISA KEV due date: {kev_due_date})" if kev_due_date else ""
        steps.append(
            {
                "step": 1,
                "action": f"CISA KEV Required Action{due_note}: {kev_required_action}",
                "source": "CISA KEV",
                "disruptive_warning": False,
                "advisory_url": advisory_urls[0] if advisory_urls else None,
            }
        )

    if fixed_version:
        ver_note = f"from {installed_version} " if installed_version else ""
        steps.append(
            {
                "step": len(steps) + 1,
                "action": (
                    f"Upgrade {product_name} {ver_note}to version {fixed_version} or later "
                    f"using the official vendor installer or package manager."
                ),
                "source": data_source,
                "disruptive_warning": True,
                "warning_detail": "Upgrading runtime or service software may restart active processes or require brief downtime.",
                "advisory_url": advisory_urls[0] if advisory_urls else None,
            }
        )
    else:
        steps.append(
            {
                "step": len(steps) + 1,
                "action": (
                    f"No verified fixed version available in cached metadata for {product_name}; "
                    f"review the official vendor advisory for a patched release or compensating controls."
                ),
                "source": data_source,
                "disruptive_warning": False,
                "advisory_url": advisory_urls[0] if advisory_urls else None,
            }
        )

    steps.append(
        {
            "step": len(steps) + 1,
            "action": "Re-run a Sentinel SOC vulnerability scan after patching to verify remediation and update scan history.",
            "source": "Sentinel SOC M05",
            "disruptive_warning": False,
            "advisory_url": None,
        }
    )
    return steps


def build_config_remediation_steps(config_key: str) -> list[dict[str, Any]]:
    """Advisory-only configuration hardening steps with explicit disruptive-change warnings."""
    templates: dict[str, list[dict[str, Any]]] = {
        "CONFIG-SMBV1-ENABLED": [
            {
                "step": 1,
                "action": "Disable the legacy SMBv1 protocol in Windows Features or via PowerShell (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol) after verifying no legacy NAS/printer requires SMBv1.",
                "source": "Microsoft Security Baseline / M02 Host Posture",
                "disruptive_warning": True,
                "warning_detail": "Disabling SMBv1 can break connectivity to very old legacy printers, scanners, or NAS devices that do not support SMBv2/v3.",
                "advisory_url": "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",
            }
        ],
        "CONFIG-RDP-NO-NLA": [
            {
                "step": 1,
                "action": "Enable Network Level Authentication (NLA) for Remote Desktop or restrict TCP 3389 to trusted management IPs / VPN.",
                "source": "CIS Microsoft Windows Benchmark / M02 Host Posture",
                "disruptive_warning": True,
                "warning_detail": "Enabling NLA or restricting TCP 3389 may lock out legacy RDP clients that do not support NLA.",
                "advisory_url": "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access",
            }
        ],
        "CONFIG-FIREWALL-DISABLED": [
            {
                "step": 1,
                "action": "Enable Windows Defender Firewall across Domain, Private, and Public profiles and audit active inbound allow rules.",
                "source": "Microsoft Security Baseline / M02 Host Posture",
                "disruptive_warning": True,
                "warning_detail": "Enabling the host firewall may block legitimate inbound application traffic unless explicit allow rules are configured.",
                "advisory_url": "https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/",
            }
        ],
        "CONFIG-SMB-LAN-EXPOSED": [
            {
                "step": 1,
                "action": "Restrict SMB (TCP 445/139) exposure to trusted LAN subnets and disable unnecessary file sharing on untrusted networks.",
                "source": "Sentinel SOC M04 Network Observation",
                "disruptive_warning": True,
                "warning_detail": "Blocking TCP 445 will interrupt Windows file sharing and mapped network drives on affected hosts.",
                "advisory_url": None,
            }
        ],
        "CONFIG-TELNET-EXPOSED": [
            {
                "step": 1,
                "action": "Disable unencrypted Telnet (TCP 23) and migrate administrative access to SSH or HTTPS.",
                "source": "Sentinel SOC M04 Network Observation",
                "disruptive_warning": True,
                "warning_detail": "Disabling Telnet will terminate active unencrypted remote management sessions.",
                "advisory_url": None,
            }
        ],
        "CONFIG-HTTP-LAN-EXPOSED": [
            {
                "step": 1,
                "action": "Prefer HTTPS/TLS over cleartext HTTP (TCP 80) for administrative interfaces and restrict management ports to trusted hosts.",
                "source": "Sentinel SOC M04 Network Observation",
                "disruptive_warning": True,
                "warning_detail": "Redirecting or disabling HTTP port 80 may affect bookmarks or legacy embedded device web UIs.",
                "advisory_url": None,
            }
        ],
    }
    return templates.get(
        config_key,
        [
            {
                "step": 1,
                "action": "Review the observed service exposure and restrict network access using host firewall or router ACLs.",
                "source": "Sentinel SOC M02/M04",
                "disruptive_warning": True,
                "warning_detail": "Restricting network ports may interrupt dependent services.",
                "advisory_url": None,
            }
        ],
    )
