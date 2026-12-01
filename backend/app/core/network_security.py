"""Network scan security boundaries: RFC1918 CIDR validation, rate limits, MAC normalization, online calculation."""
import ipaddress
import re
from datetime import datetime, timedelta
from typing import Optional

from fastapi import HTTPException, status

MAX_SCAN_HOSTS = 1024  # Cap single LAN scan at /22 (1,024 addresses) to prevent broadcast/laptop saturation
MIN_RATE_LIMIT_HOSTS_PER_SEC = 1
MAX_RATE_LIMIT_HOSTS_PER_SEC = 25
DEFAULT_RATE_LIMIT_HOSTS_PER_SEC = 15
DEVICE_ONLINE_WINDOW_SECONDS = 900  # 15 minutes since last_seen

_CIDR_RE = re.compile(r"^[0-9./:\s]+$")


def validate_authorized_private_cidr(raw_cidr: str, max_hosts: int = MAX_SCAN_HOSTS) -> str:
    """Strictly validate an authorized local IPv4 RFC1918 CIDR target; reject malformed, public, or oversized ranges."""
    cleaned = (raw_cidr or "").strip()
    if not cleaned or not _CIDR_RE.match(cleaned) or "/" not in cleaned:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed CIDR target: expected an explicit IPv4 private subnet (e.g. 192.168.1.0/24).",
        )
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid network CIDR syntax: '{cleaned}'.",
        )

    if net.version != 4:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only IPv4 local RFC1918 subnets are permitted for active LAN scans.",
        )

    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified or not net.is_private:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Refused scan target: arbitrary public, loopback, link-local, or multicast IP ranges are forbidden.",
        )

    # Specifically ensure RFC1918 (ipaddress.is_private in Python 3.11+ treats 100.64/10 CGNAT or some special blocks carefully)
    rfc1918_blocks = (
        ipaddress.IPv4Network("10.0.0.0/8"),
        ipaddress.IPv4Network("172.16.0.0/12"),
        ipaddress.IPv4Network("192.168.0.0/16"),
    )
    if not any(net.subnet_of(block) for block in rfc1918_blocks):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Refused scan target: subnet must fall inside RFC1918 private space (10/8, 172.16/12, or 192.168/16).",
        )

    if net.num_addresses > max_hosts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Refused scan target: CIDR '{net}' ({net.num_addresses} addresses) exceeds max {max_hosts} hosts per scan (/22 minimum).",
        )

    return str(net)


def validate_target_in_consented_scope(target_cidr: str, allowed_cidrs: list[str]) -> bool:
    """Return True only if target_cidr is identical to or a strict subnet of an authorized private CIDR."""
    try:
        target = ipaddress.IPv4Network(target_cidr, strict=False)
    except ValueError:
        return False
    for entry in allowed_cidrs or []:
        try:
            allowed = ipaddress.IPv4Network(str(entry).strip(), strict=False)
            if target.subnet_of(allowed):
                return True
        except ValueError:
            continue
    return False


def clamp_rate_limit(rate: Optional[int]) -> int:
    if rate is None:
        return DEFAULT_RATE_LIMIT_HOSTS_PER_SEC
    return max(MIN_RATE_LIMIT_HOSTS_PER_SEC, min(MAX_RATE_LIMIT_HOSTS_PER_SEC, int(rate)))


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    cleaned = mac.strip().upper().replace("-", ":").replace(".", ":")
    parts = cleaned.split(":")
    if len(parts) == 3 and all(len(p) == 4 for p in parts):
        cleaned = ":".join(f"{p[:2]}:{p[2:]}" for p in parts)
    if not re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", cleaned):
        return None
    if cleaned in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return None
    return cleaned


def is_mac_locally_administered(mac: Optional[str]) -> bool:
    """Return True if IEEE 802 locally-administered (randomized) U/L bit (0x02 in first octet) is set."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    try:
        first_octet = int(norm[:2], 16)
        return bool(first_octet & 0x02)
    except ValueError:
        return False


def compute_device_online(last_seen: Optional[datetime], now: Optional[datetime] = None) -> bool:
    if not last_seen:
        return False
    ref = now or datetime.utcnow()
    return (ref - last_seen) <= timedelta(seconds=DEVICE_ONLINE_WINDOW_SECONDS)
