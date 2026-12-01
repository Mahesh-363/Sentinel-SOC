"""Passive ARP neighbor discovery enriched with offline IEEE OUI lookups and honest classification."""
import ipaddress
import re
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from sentinel_sensor.data.oui_lookup import lookup_oui_vendor


def classify_lan_device(
    ip_address: str,
    mac_address: Optional[str] = None,
    vendor: Optional[str] = None,
    mac_is_randomized: bool = False,
    hostname: Optional[str] = None,
    mdns_services: Optional[List[str]] = None,
    ssdp_text: Optional[str] = None,
    open_ports: Optional[List[Dict[str, Any]]] = None,
    gateway_ip: Optional[str] = None,
) -> Tuple[str, int, List[str]]:
    """
    Classify a LAN device transparently from observed signals with explicit confidence (0-100).
    Returns (device_type, device_confidence, classification_basis).
    """
    basis: List[str] = []
    dev_type = "Unknown"
    confidence = 25

    if gateway_ip and ip_address == gateway_ip:
        dev_type = "Router"
        confidence = 92
        basis.append("Default route gateway match")

    vendor_low = (vendor or "").lower()
    host_low = (hostname or "").lower()
    ssdp_low = (ssdp_text or "").lower()
    mdns_low = " ".join(mdns_services or []).lower()
    ports = {int(p["port"]) for p in (open_ports or []) if isinstance(p, dict) and p.get("port")}

    if mac_is_randomized:
        basis.append("Locally-administered / randomized MAC address")
    elif vendor:
        basis.append(f"IEEE OUI: {vendor[:60]}")

    # Port / mDNS / SSDP / Hostname / OUI signals (never overwrite confirmed gateway role)
    if dev_type == "Unknown":
        if any(k in ssdp_low or k in mdns_low or k in vendor_low or k in host_low for k in ("brother", "canon", "epson", "hewlett", "xerox", "_ipp._tcp", "_printer._tcp")) or (ports & {515, 631, 9100}):
            dev_type = "Printer"
            confidence = 80 if (ports & {631, 9100} or "_ipp" in mdns_low) else 62
            basis.append("Printing service / OUI signal")
        elif any(k in vendor_low or k in host_low or k in mdns_low for k in ("ubiquiti", "tp-link", "netgear", "asus", "cisco", "mikrotik", "d-link", "linksys", "zyxel", "router")):
            dev_type = "Router" if ip_address.endswith(".1") else "Network Appliance"
            confidence = 72
            basis.append("Networking vendor / hostname cue")
        elif any(k in vendor_low or k in mdns_low or k in ssdp_low or k in host_low for k in ("espressif", "tuya", "raspberry", "sonos", "roku", "philips", "ring", "nest", "shelly", "_hap._tcp", "_googlecast._tcp", "chromecast", "alexa", "echo", "smarttv", "bravia", "tizen")):
            dev_type = "IoT"
            confidence = 75 if (mdns_low or ssdp_low) else 60
            basis.append("IoT / media / mDNS / SSDP cue")
        elif any(k in host_low for k in ("iphone", "ipad", "android", "pixel", "galaxy", "oneplus", "xiaomi", "phone")):
            dev_type = "Mobile"
            confidence = 68
            basis.append("Hostname mobile cue")
        elif 1883 in ports:
            dev_type = "IoT"
            confidence = 70
            basis.append("MQTT (1883) open")
        elif 3389 in ports or 445 in ports or any(k in vendor_low or k in host_low for k in ("intel", "dell", "lenovo", "microsoft", "apple", "acer", "desktop", "laptop", "thinkpad", "macbook")):
            dev_type = "Workstation"
            confidence = 72 if (3389 in ports or host_low) else 52
            basis.append("Workstation OUI / SMB / RDP signal")
        elif 22 in ports and (80 in ports or 443 in ports):
            dev_type = "Server / NAS"
            confidence = 64
            basis.append("SSH + HTTP/HTTPS open")
        elif mac_is_randomized:
            dev_type = "Mobile"
            confidence = 40
            basis.append("Randomized MAC (likely mobile/laptop client)")
        elif vendor:
            dev_type = "Endpoint"
            confidence = 45
        else:
            dev_type = "Unknown"
            confidence = 25

    if not basis:
        basis.append("Passive ARP neighbor cache")
    return dev_type, min(98, max(20, confidence)), basis


def parse_arp_output(
    arp_output: str,
    gateway_ip: Optional[str] = None,
    subnet_cidr: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Parse `arp -a` output (Windows/Linux) with strict RFC1918 filtering and offline OUI lookup."""
    devices: List[Dict[str, Any]] = []
    seen_ips = set()
    net_filter = None
    if subnet_cidr:
        try:
            net_filter = ipaddress.IPv4Network(subnet_cidr, strict=False)
        except ValueError:
            net_filter = None

    for line in (arp_output or "").splitlines():
        ip_match = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
        mac_match = re.search(
            r"([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})",
            line,
        )
        if not ip_match or not mac_match:
            continue

        ip_str = ip_match.group(1)
        if ip_str in seen_ips:
            continue
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue

        if (
            ip_obj.is_multicast
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
            or not ip_obj.is_private
            or ip_str.endswith(".255")
            or ip_str.endswith(".0")
        ):
            continue
        if net_filter and ip_obj == net_filter.broadcast_address:
            continue

        oui = lookup_oui_vendor(mac_match.group(1))
        if not oui["mac_address"]:
            continue

        dev_type, conf, basis = classify_lan_device(
            ip_address=ip_str,
            mac_address=oui["mac_address"],
            vendor=oui["vendor"],
            mac_is_randomized=oui["mac_is_randomized"],
            gateway_ip=gateway_ip,
        )
        seen_ips.add(ip_str)
        devices.append(
            {
                "ip_address": ip_str,
                "mac_address": oui["mac_address"],
                "hostname": None,
                "dhcp_hostname": None,
                "dns_name": None,
                "gateway_ip": gateway_ip,
                "subnet_cidr": subnet_cidr,
                "vendor": oui["vendor"],
                "device_type": dev_type,
                "device_confidence": conf,
                "classification_basis": basis,
                "mac_is_randomized": oui["mac_is_randomized"],
                "discovery_method": "ARP",
            }
        )
    return devices


def discover_local_devices(
    gateway_ip: Optional[str] = None,
    subnet_cidr: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Passively inspect host ARP cache for observed local neighbors with IEEE OUI enrichment."""
    try:
        output = subprocess.check_output(["arp", "-a"], stderr=subprocess.DEVNULL, text=True, timeout=5)
        return parse_arp_output(output, gateway_ip=gateway_ip, subnet_cidr=subnet_cidr)
    except Exception:
        return []
