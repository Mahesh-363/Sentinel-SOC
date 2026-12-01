import ipaddress
from typing import Dict, Any, Optional

def classify_ip(ip_str: str) -> Dict[str, Any]:
    """
    Parses and strictly classifies an IP address into:
    Public, Private, Loopback, Link-local, Reserved, or Invalid.
    """
    if not ip_str or not isinstance(ip_str, str):
        return {
            "ip": ip_str,
            "version": 0,
            "classification": "Invalid",
            "is_valid": False,
            "is_public": False,
            "is_private": False,
            "is_loopback": False
        }
    
    cleaned = ip_str.strip().split("%")[0]  # Strip IPv6 zone ID if present
    try:
        obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return {
            "ip": ip_str,
            "version": 0,
            "classification": "Invalid",
            "is_valid": False,
            "is_public": False,
            "is_private": False,
            "is_loopback": False
        }
    
    classification = "Public"
    if obj.is_loopback:
        classification = "Loopback"
    elif obj.is_link_local:
        classification = "Link-local"
    elif obj.is_private:
        classification = "Private"
    elif obj.is_reserved or obj.is_unspecified or obj.is_multicast:
        classification = "Reserved"
    else:
        classification = "Public"
        
    return {
        "ip": str(obj),
        "version": obj.version,
        "classification": classification,
        "is_valid": True,
        "is_public": classification == "Public",
        "is_private": classification == "Private",
        "is_loopback": classification == "Loopback",
        "is_link_local": classification == "Link-local"
    }

def get_approximate_geoip(ip_str: str, demo_mode: bool = False) -> Dict[str, Any]:
    """
    Provides approximate country, ASN, and reputation for an IP address.
    Returns factual RFC classification for private/reserved networks.
    Demo sample entries are ONLY returned when demo_mode=True.
    """
    classification_info = classify_ip(ip_str)
    if not classification_info["is_valid"] or not classification_info["is_public"]:
        return {
            "country": "Local / Private Network",
            "country_code": "LOCAL",
            "city": "Internal",
            "asn": "AS0 (Private)",
            "as_org": "Internal Network",
            "reputation_score": 0,
            "threat_level": "Benign",
            "is_demo": False,
        }

    if demo_mode:
        from backend.app.db.demo_data import lookup_demo_ip
        demo_res = lookup_demo_ip(ip_str)
        if demo_res:
            return demo_res

    return {
        "country": None,
        "country_code": None,
        "city": None,
        "asn": None,
        "as_org": None,
        "reputation_score": None,
        "threat_level": "Unknown",
        "is_demo": False,
    }

def is_ip_in_network(ip_str: str, cidr_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        net = ipaddress.ip_network(cidr_str.strip(), strict=False)
        return ip in net
    except Exception:
        return False


def is_trusted_proxy(remote_host: Optional[str], trusted_proxies: list[str]) -> bool:
    """Return True if remote_host matches an explicit IP or CIDR in trusted_proxies."""
    if not remote_host or not trusted_proxies:
        return False
    host = remote_host.strip()
    if host in trusted_proxies:
        return True
    try:
        ip_obj = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return False
    for entry in trusted_proxies:
        candidate = entry.strip()
        if not candidate or candidate == "*":
            continue
        try:
            if "/" in candidate:
                if ip_obj in ipaddress.ip_network(candidate, strict=False):
                    return True
            elif ip_obj == ipaddress.ip_address(candidate):
                return True
        except ValueError:
            continue
    return False


def parse_valid_ip(raw: Optional[str]) -> Optional[str]:
    """Validate and normalize a single IP literal, returning None if invalid."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().split("%")[0]
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None
