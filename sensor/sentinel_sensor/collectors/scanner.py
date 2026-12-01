"""Authorized RFC1918 local network scanner (M03/M04) with strict consent, scope, and rate guardrails."""
import hashlib
import ipaddress
import platform
import re
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sentinel_sensor.collectors.discovery import classify_lan_device, parse_arp_output
from sentinel_sensor.collectors.network import (
    collect_local_network_context,
    collect_network_interfaces,
    collect_public_internet_context,
)

MAX_SCAN_HOSTS = 1024  # Cap at /22
MIN_RATE_LIMIT = 1
MAX_RATE_LIMIT = 25

# Documented non-destructive TCP ports for M04 home/SMB LAN exposure checks
SAFE_EXPOSURE_PORTS: List[Tuple[int, str]] = [
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (53, "DNS"),
    (80, "HTTP"),
    (139, "NetBIOS-SSN"),
    (443, "HTTPS"),
    (445, "SMB"),
    (515, "LPD"),
    (548, "AFP"),
    (631, "IPP"),
    (1883, "MQTT"),
    (3389, "RDP"),
    (5000, "UPnP/HTTP"),
    (8080, "HTTP-Alt"),
    (9100, "JetDirect"),
]

_PORT_SERVICE_MAP = dict(SAFE_EXPOSURE_PORTS)
_CIDR_RE = re.compile(r"^[0-9./:\s]+$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_scan_request(
    target_cidr: str,
    allowed_cidrs: List[str],
    consent_id: Optional[str],
    rate_limit_hosts_per_sec: int = 15,
) -> Tuple[ipaddress.IPv4Network, int]:
    """
    Independently verify explicit consent, RFC1918 private bounds, size <= 1024, and allowlist match.
    Raises ValueError on any violation before a single packet is ever sent.
    """
    if not consent_id or not str(consent_id).strip():
        raise ValueError("Scan refused on sensor: explicit consent_id is required.")

    cleaned = (target_cidr or "").strip()
    if not cleaned or not _CIDR_RE.match(cleaned) or "/" not in cleaned:
        raise ValueError("Scan refused on sensor: malformed target CIDR.")

    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Scan refused on sensor: invalid CIDR '{cleaned}'.") from exc

    if net.version != 4:
        raise ValueError("Scan refused on sensor: only IPv4 RFC1918 local networks are supported.")

    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified or not net.is_private:
        raise ValueError("Scan refused on sensor: public, loopback, link-local, or multicast targets are forbidden.")

    rfc1918 = (
        ipaddress.IPv4Network("10.0.0.0/8"),
        ipaddress.IPv4Network("172.16.0.0/12"),
        ipaddress.IPv4Network("192.168.0.0/16"),
    )
    if not any(net.subnet_of(block) for block in rfc1918):
        raise ValueError("Scan refused on sensor: target CIDR falls outside RFC1918 private space.")

    if net.num_addresses > MAX_SCAN_HOSTS:
        raise ValueError(f"Scan refused on sensor: target '{net}' exceeds {MAX_SCAN_HOSTS} hosts cap.")

    allowed_nets: List[ipaddress.IPv4Network] = []
    for raw in allowed_cidrs or []:
        try:
            anet = ipaddress.IPv4Network(str(raw).strip(), strict=False)
            if anet.version == 4 and any(anet.subnet_of(block) for block in rfc1918):
                allowed_nets.append(anet)
        except ValueError:
            continue

    if not allowed_nets or not any(net.subnet_of(anet) for anet in allowed_nets):
        raise ValueError(f"Scan refused on sensor: '{net}' is not inside consented allowed_cidrs.")

    clamped_rate = max(MIN_RATE_LIMIT, min(MAX_RATE_LIMIT, int(rate_limit_hosts_per_sec or 15)))
    return net, clamped_rate


def _ping_host(ip_str: str) -> bool:
    """Ping a single RFC1918 host without invoking a shell."""
    is_win = platform.system().lower() == "windows"
    cmd = ["ping", "-n", "1", "-w", "350", ip_str] if is_win else ["ping", "-c", "1", "-W", "1", ip_str]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5, shell=False)
        return proc.returncode == 0
    except Exception:
        return False


def parse_ssdp_response(raw_text: str) -> Dict[str, Optional[str]]:
    """Extract SERVER / USN / LOCATION hints from a UPnP SSDP response packet."""
    server = None
    usn = None
    for line in (raw_text or "").splitlines():
        low = line.lower()
        if low.startswith("server:"):
            server = line.split(":", 1)[1].strip()[:120]
        elif low.startswith("usn:"):
            usn = line.split(":", 1)[1].strip()[:120]
    return {"server": server, "usn": usn}


def _discover_ssdp_neighbors(timeout_sec: float = 1.2) -> Dict[str, str]:
    """Send a local UPnP SSDP M-SEARCH multicast probe on RFC1918 LAN and collect responding IPs."""
    results: Dict[str, str] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.SOCK_UDP)
        sock.settimeout(0.35)
        sock.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
                src_ip = addr[0]
                parsed = parse_ssdp_response(data.decode("utf-8", errors="ignore"))
                summary = parsed.get("server") or parsed.get("usn")
                if summary:
                    results[src_ip] = summary
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return results


def parse_mdns_dns_labels(packet: bytes) -> List[str]:
    """Extract ASCII DNS-SD / .local host/service strings safely from a raw mDNS UDP payload."""
    strings: List[str] = []
    for m in re.finditer(rb"[a-zA-Z0-9_\-]{2,48}(?:\.[a-zA-Z0-9_\-]{1,32})*\.local\b|_[a-zA-Z0-9\-]{2,24}\._(?:tcp|udp)", packet or b""):
        try:
            s = m.group(0).decode("ascii", errors="ignore")
            if s and s not in strings:
                strings.append(s[:80])
        except Exception:
            continue
    return strings


def _discover_mdns_neighbors(timeout_sec: float = 1.2) -> Dict[str, List[str]]:
    """Query local mDNS service discovery multicast group 224.0.0.251:5353 cleanly using stdlib UDP."""
    results: Dict[str, List[str]] = {}
    # Standard DNS query for _services._dns-sd._udp.local PTR (IN)
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    qname = b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
    question = qname + struct.pack(">HH", 12, 1)  # QTYPE=PTR, QCLASS=IN
    packet = header + question

    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.SOCK_UDP)
        sock.settimeout(0.35)
        sock.sendto(packet, ("224.0.0.251", 5353))
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                src_ip = addr[0]
                labels = parse_mdns_dns_labels(data)
                if labels:
                    existing = results.setdefault(src_ip, [])
                    for lbl in labels:
                        if lbl not in existing:
                            existing.append(lbl)
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return results


def collect_local_host_ipv4_addresses(local_ctx: Optional[Dict[str, Any]] = None) -> set[str]:
    """Enumerate all local IPv4 addresses assigned to the scanning sensor host across all interfaces."""
    local_ips: set[str] = {"127.0.0.1"}
    try:
        net_info = collect_network_interfaces()
        for iface in net_info.get("interfaces") or []:
            for ip_val in iface.get("ipv4") or []:
                cleaned = str(ip_val).strip()
                if cleaned:
                    local_ips.add(cleaned)
        for ip_val in net_info.get("private_ips") or []:
            cleaned = str(ip_val).strip()
            if cleaned:
                local_ips.add(cleaned)
    except Exception:
        pass
    if isinstance(local_ctx, dict) and local_ctx.get("local_ip"):
        local_ips.add(str(local_ctx["local_ip"]).strip())
    return local_ips


def _probe_safe_ports(
    ip_str: str,
    ports: List[Tuple[int, str]],
    stop_event: Optional[threading.Event] = None,
) -> List[Dict[str, Any]]:
    open_ports: List[Dict[str, Any]] = []
    for port, svc in ports:
        if stop_event and stop_event.is_set():
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.35)
        try:
            if s.connect_ex((ip_str, port)) == 0:
                open_ports.append({"port": port, "service": svc})
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
        time.sleep(0.03)  # Bounded port pace (<= ~33 connects/s per host)
    return open_ports


def _build_exposure_findings(devices: List[Dict[str, Any]], now_iso: str) -> List[Dict[str, Any]]:
    """Build real M04 exposure findings strictly from observed open ports on local devices."""
    findings: List[Dict[str, Any]] = []
    risk_rules = {
        23: ("High", "Unencrypted Telnet service exposed on LAN device", "Disable Telnet and use SSH or HTTPS administration."),
        21: ("Medium", "Unencrypted FTP service exposed on LAN device", "Disable anonymous/plaintext FTP or switch to SFTP."),
        1883: ("Medium", "Unencrypted MQTT broker port (1883) exposed on LAN", "Require authentication and TLS (8883) if supported."),
        3389: ("Medium", "Remote Desktop (RDP) port 3389 reachable on local network", "Restrict RDP to trusted endpoints and enable NLA."),
        445: ("Medium", "SMB file sharing port (445) exposed on LAN host", "Verify SMB signing and ensure shares are not open to guests."),
        80: ("Low", "Plaintext HTTP web interface (port 80) exposed on LAN", "Prefer HTTPS where the device supports encrypted management."),
        8080: ("Low", "Plaintext HTTP management port (8080) exposed on LAN", "Confirm authentication is enabled on local web portal."),
    }
    for dev in devices:
        ip_str = dev.get("ip_address")
        label = dev.get("hostname") or dev.get("vendor") or ip_str
        for p in dev.get("open_ports") or []:
            port_num = int(p.get("port") or 0)
            if port_num not in risk_rules:
                continue
            sev, title_prefix, rec = risk_rules[port_num]
            # Avoid noisy HTTP finding on every HTTPS router unless plaintext-only HTTP without 443
            open_set = {int(x["port"]) for x in dev.get("open_ports") or []}
            if port_num == 80 and 443 in open_set and dev.get("device_type") == "Router":
                continue
            fp_src = f"netscan:{ip_str}:{port_num}"
            fid = f"net-{hashlib.sha256(fp_src.encode('utf-8')).hexdigest()[:16]}"
            findings.append(
                {
                    "id": fid,
                    "source_check": "authorized_lan_port_exposure",
                    "title": f"{title_prefix} ({ip_str}:{port_num})",
                    "severity": sev,
                    "status": "Open",
                    "target": f"{ip_str}:{port_num}",
                    "description": f"Authorized local network scan detected port {port_num} ({p.get('service')}) open on {label} ({ip_str}).",
                    "evidence": f"TCP connect succeeded on {ip_str}:{port_num} during consented LAN scan.",
                    "remediation": rec,
                    "detected_at": now_iso,
                }
            )
    return findings


class SafeNetworkScanner:
    """Rate-limited, non-privileged RFC1918 local network scanner."""

    def run_consented_scan(
        self,
        target_cidr: str,
        allowed_cidrs: List[str],
        consent_id: Optional[str],
        rate_limit_hosts_per_sec: int = 15,
        scan_ports: bool = True,
        scan_run_id: Optional[str] = None,
        command_id: Optional[str] = None,
        stop_event: Optional[threading.Event] = None,
        include_public_context: bool = False,
    ) -> Dict[str, Any]:
        net, rate = validate_scan_request(
            target_cidr=target_cidr,
            allowed_cidrs=allowed_cidrs,
            consent_id=consent_id,
            rate_limit_hosts_per_sec=rate_limit_hosts_per_sec,
        )
        started_at = _utc_now_iso()
        local_ctx = collect_local_network_context()
        gw_ip = local_ctx.get("gateway_ip")
        local_host_ips = collect_local_host_ipv4_addresses(local_ctx)
        if gw_ip and gw_ip not in {str(local_ctx.get("local_ip") or "").strip()}:
            local_host_ips.discard(str(gw_ip).strip())

        # 1. Rate-limited ping sweep across usable IPv4 hosts in net (max 1022)
        hosts = [str(h) for h in net.hosts()]
        alive_via_ping = set()
        batch_size = min(rate, 25)
        for idx in range(0, len(hosts), batch_size):
            if stop_event and stop_event.is_set():
                break
            chunk = hosts[idx : idx + batch_size]
            t0 = time.monotonic()
            with ThreadPoolExecutor(max_workers=min(len(chunk), 16)) as pool:
                for ip_str, alive in zip(chunk, pool.map(_ping_host, chunk)):
                    if alive:
                        alive_via_ping.add(ip_str)
            elapsed = time.monotonic() - t0
            min_window = len(chunk) / float(rate)
            if elapsed < min_window and not (stop_event and stop_event.is_set()):
                time.sleep(min(1.0, min_window - elapsed))

        # 2. Passive ARP snapshot (captures hosts seen during ping even with ICMP firewalling)
        arp_devices: Dict[str, Dict[str, Any]] = {}
        try:
            arp_raw = subprocess.check_output(["arp", "-a"], stderr=subprocess.DEVNULL, text=True, timeout=5)
            for d in parse_arp_output(arp_raw, gateway_ip=gw_ip, subnet_cidr=str(net)):
                if ipaddress.IPv4Address(d["ip_address"]) in net:
                    arp_devices[d["ip_address"]] = d
        except Exception:
            pass

        # 3. Multicast mDNS & UPnP SSDP enrichment inside local segment
        mdns_map = _discover_mdns_neighbors() if not (stop_event and stop_event.is_set()) else {}
        ssdp_map = _discover_ssdp_neighbors() if not (stop_event and stop_event.is_set()) else {}

        all_ips = sorted(set(arp_devices.keys()) | alive_via_ping, key=lambda s: tuple(int(p) for p in s.split(".")))
        merged_devices: List[Dict[str, Any]] = []

        for ip_str in all_ips:
            if stop_event and stop_event.is_set():
                break
            base = dict(arp_devices.get(ip_str) or {
                "ip_address": ip_str,
                "mac_address": None,
                "vendor": None,
                "mac_is_randomized": False,
                "gateway_ip": gw_ip,
                "subnet_cidr": str(net),
            })

            # Safe local reverse DNS only within consented subnet
            dns_name: Optional[str] = None
            try:
                resolved, _, _ = socket.gethostbyaddr(ip_str)
                if resolved and resolved != ip_str:
                    dns_name = resolved.rstrip(".")[:128]
            except Exception:
                pass

            mdns_labels = mdns_map.get(ip_str, [])
            mdns_host = next((lbl[:-6] if lbl.endswith(".local") else lbl for lbl in mdns_labels if not lbl.startswith("_")), None)
            ssdp_txt = ssdp_map.get(ip_str)

            hostname = base.get("hostname") or mdns_host or dns_name
            is_self_host = ip_str in local_host_ips
            open_ports = (
                _probe_safe_ports(ip_str, SAFE_EXPOSURE_PORTS, stop_event=stop_event)
                if (scan_ports and not is_self_host)
                else []
            )

            methods = ["PING" if ip_str in alive_via_ping else "ARP"]
            if ip_str in arp_devices and "ARP" not in methods:
                methods.append("ARP")
            if mdns_labels:
                methods.append("MDNS")
            if ssdp_txt:
                methods.append("SSDP")
            if open_ports:
                methods.append("PORTS")

            dev_type, conf, basis = classify_lan_device(
                ip_address=ip_str,
                mac_address=base.get("mac_address"),
                vendor=base.get("vendor"),
                mac_is_randomized=bool(base.get("mac_is_randomized")),
                hostname=hostname,
                mdns_services=mdns_labels,
                ssdp_text=ssdp_txt,
                open_ports=open_ports,
                gateway_ip=gw_ip,
            )

            base["hostname"] = hostname
            base["dns_name"] = dns_name
            base["device_type"] = dev_type
            base["device_confidence"] = conf
            base["classification_basis"] = basis
            base["open_ports"] = open_ports
            base["discovery_method"] = "+".join(methods)
            merged_devices.append(base)

        completed_at = _utc_now_iso()
        findings = _build_exposure_findings(merged_devices, completed_at)
        gw_mac = arp_devices.get(gw_ip, {}).get("mac_address") if gw_ip else None

        return {
            "scan_run_id": scan_run_id,
            "command_id": command_id,
            "consent_id": consent_id,
            "target_cidr": str(net),
            "scan_mode": "ARP+PING+MDNS+SSDP+PORTS" if scan_ports else "ARP+PING+MDNS+SSDP",
            "status": "ABORTED" if (stop_event and stop_event.is_set()) else "COMPLETED",
            "rate_limit_applied": rate,
            "started_at": started_at,
            "completed_at": completed_at,
            "gateway_ip": gw_ip,
            "gateway_mac": gw_mac,
            "interface_name": local_ctx.get("interface_name"),
            "wifi_ssid": local_ctx.get("wifi_ssid"),
            "hotspot_active": bool(local_ctx.get("hotspot_active", False)),
            "devices": merged_devices,
            "internet_context": None,
            "findings": findings,
        }
