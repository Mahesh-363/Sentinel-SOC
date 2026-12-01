"""Offline IEEE MA-L OUI vendor lookup with strict MAC-randomization awareness."""
import gzip
import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

_OUI_CACHE: Optional[Dict[str, str]] = None
_OUI_DATA_PATH = Path(__file__).resolve().parent / "oui.json.gz"
_MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    cleaned = mac.strip().upper().replace("-", ":").replace(".", ":")
    parts = cleaned.split(":")
    if len(parts) == 3 and all(len(p) == 4 for p in parts):
        cleaned = ":".join(f"{p[:2]}:{p[2:]}" for p in parts)
    if not _MAC_RE.fullmatch(cleaned):
        return None
    if cleaned in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return None
    return cleaned


def is_mac_locally_administered(mac: Optional[str]) -> bool:
    """Return True if the IEEE 802 locally-administered bit (bit 1 of first octet) is set."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    try:
        first_octet = int(norm[:2], 16)
        return bool(first_octet & 0x02)
    except ValueError:
        return False


def _load_oui_prefixes() -> Dict[str, str]:
    global _OUI_CACHE
    if _OUI_CACHE is not None:
        return _OUI_CACHE
    try:
        if _OUI_DATA_PATH.exists():
            raw = gzip.decompress(_OUI_DATA_PATH.read_bytes()).decode("utf-8")
            parsed = json.loads(raw)
            prefixes = parsed.get("prefixes")
            if isinstance(prefixes, dict):
                _OUI_CACHE = prefixes
                return _OUI_CACHE
    except Exception:
        pass
    _OUI_CACHE = {}
    return _OUI_CACHE


def lookup_oui_vendor(mac: Optional[str]) -> Dict[str, Any]:
    """
    Resolve an offline IEEE OUI manufacturer string.
    If the MAC has its locally-administered bit set (private/randomized MAC),
    never return a fabricated IEEE manufacturer.
    """
    norm = normalize_mac(mac)
    if not norm:
        return {"mac_address": None, "vendor": None, "mac_is_randomized": False}
    if is_mac_locally_administered(norm):
        return {"mac_address": norm, "vendor": None, "mac_is_randomized": True}
    prefix = norm[:8]  # AA:BB:CC
    vendor = _load_oui_prefixes().get(prefix)
    return {
        "mac_address": norm,
        "vendor": vendor if vendor else None,
        "mac_is_randomized": False,
    }
