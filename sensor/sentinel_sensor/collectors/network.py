"""Local network interface, Wi-Fi/gateway context, and terms-compliant public IP/ASN/RDAP lookup."""
import ipaddress
import json
import platform
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional

import dns.resolver
import httpx
import psutil

GEO_DISCLAIMER = (
    "Approximate regional allocation from public IP/ASN registry data only. "
    "Does not identify a precise street address or individual."
)

_INTERNET_CACHE_TTL_SECONDS = 600
_internet_cache_ts: float = 0.0
_internet_cache_val: Optional[Dict[str, Any]] = None


def collect_network_interfaces() -> Dict[str, Any]:
    """Enumerate host network interfaces, private IP assignments, and MAC addresses."""
    interfaces = []
    private_ips = []
    mac_addresses = []

    addrs = psutil.net_if_addrs()
    for iface_name, addr_list in addrs.items():
        iface_info: Dict[str, Any] = {"name": iface_name, "ipv4": [], "mac": None}
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                iface_info["ipv4"].append(addr.address)
                if not addr.address.startswith("127."):
                    private_ips.append(addr.address)
            elif getattr(psutil, "AF_LINK", None) and addr.family == psutil.AF_LINK:
                iface_info["mac"] = addr.address
                if addr.address:
                    mac_addresses.append(addr.address)
            elif hasattr(socket, "AF_PACKET") and addr.family == socket.AF_PACKET:
                iface_info["mac"] = addr.address
                if addr.address:
                    mac_addresses.append(addr.address)
        interfaces.append(iface_info)

    return {
        "interfaces": interfaces,
        "private_ips": list(set(private_ips)),
        "mac_addresses": list(set(mac_addresses)),
    }


def _mask_bssid(bssid: Optional[str]) -> Optional[str]:
    if not bssid:
        return None
    parts = re.split(r"[:\-]", bssid.strip().lower())
    if len(parts) != 6:
        return None
    return f"{parts[0]}:{parts[1]}:{parts[2]}:**:**:{parts[5]}"


def parse_netsh_wlan_interfaces(raw_output: str) -> Dict[str, Any]:
    """Parse Windows `netsh wlan show interfaces` text honestly, masking BSSID and noting OS limits."""
    result: Dict[str, Any] = {
        "wifi_ssid": None,
        "wifi_bssid_masked": None,
        "wifi_security": None,
        "wifi_signal_percent": None,
        "adapter_name": None,
        "limits_note": "Windows Wi-Fi BSSID last octets masked; OS location services not invoked.",
    }
    if not raw_output:
        return result

    lower = raw_output.lower()
    if "location permission" in lower or "requires location" in lower:
        result["limits_note"] = (
            "Windows 11 location privacy guard restricted Wi-Fi SSID/BSSID visibility for standard users."
        )
        return result

    for line in raw_output.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if not val:
            continue
        if key == "name":
            result["adapter_name"] = val
        elif key == "ssid" and result["wifi_ssid"] is None:
            result["wifi_ssid"] = val
        elif key in ("ap bssid", "bssid"):
            result["wifi_bssid_masked"] = _mask_bssid(val)
        elif key == "authentication":
            result["wifi_security"] = val
        elif key == "signal":
            m = re.search(r"(\d+)\s*%", val)
            if m:
                result["wifi_signal_percent"] = int(m.group(1))
    return result


def parse_windows_ipconfig_json(raw_json: str) -> Dict[str, Optional[str]]:
    """Parse `Get-NetIPConfiguration` JSON payload into active gateway, interface, local IP, and CIDR."""
    out: Dict[str, Optional[str]] = {
        "interface_name": None,
        "local_ip": None,
        "gateway_ip": None,
        "subnet_cidr": None,
    }
    if not raw_json or not raw_json.strip():
        return out
    try:
        parsed = json.loads(raw_json)
        items = parsed if isinstance(parsed, list) else [parsed]
    except Exception:
        return out

    for item in items:
        if not isinstance(item, dict):
            continue
        gw_raw = item.get("IPv4DefaultGateway")
        gw_ip = None
        if isinstance(gw_raw, list) and gw_raw:
            gw_ip = gw_raw[0].get("NextHop") if isinstance(gw_raw[0], dict) else None
        elif isinstance(gw_raw, dict):
            gw_ip = gw_raw.get("NextHop")

        ipv4_raw = item.get("IPv4Address")
        ipv4_entry = ipv4_raw[0] if isinstance(ipv4_raw, list) and ipv4_raw else (ipv4_raw if isinstance(ipv4_raw, dict) else None)
        ip_str = ipv4_entry.get("IPAddress") if ipv4_entry else None
        prefix_len = ipv4_entry.get("PrefixLength") if ipv4_entry else None

        if ip_str and (gw_ip or not out["local_ip"]):
            subnet_cidr = None
            try:
                plen = int(prefix_len) if prefix_len is not None else 24
                iface_net = ipaddress.IPv4Interface(f"{ip_str}/{plen}").network
                if iface_net.is_private and not iface_net.is_loopback and not iface_net.is_link_local:
                    subnet_cidr = str(iface_net)
            except Exception:
                subnet_cidr = None
            out["interface_name"] = item.get("InterfaceAlias") or out["interface_name"]
            out["local_ip"] = ip_str
            if gw_ip:
                out["gateway_ip"] = gw_ip
            if subnet_cidr:
                out["subnet_cidr"] = subnet_cidr
            if gw_ip:
                break
    return out


def _detect_windows_hotspot() -> bool:
    """Detect whether a Windows Mobile Hotspot (Wi-Fi Direct Virtual Adapter) is active with IPv4."""
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        for iface_name, addr_list in addrs.items():
            low = iface_name.lower()
            if "local area connection*" in low or "wi-fi direct" in low:
                st = stats.get(iface_name)
                if st and st.isup and any(a.family == socket.AF_INET and a.address.startswith("192.168.137.") for a in addr_list):
                    return True
    except Exception:
        pass
    return False


def collect_local_network_context() -> Dict[str, Any]:
    """Read active local gateway, RFC1918 subnet CIDR, adapter, and Windows Wi-Fi/hotspot metadata."""
    ctx: Dict[str, Any] = {
        "interface_name": None,
        "local_ip": None,
        "gateway_ip": None,
        "subnet_cidr": None,
        "wifi_ssid": None,
        "wifi_bssid_masked": None,
        "wifi_security": None,
        "wifi_signal_percent": None,
        "adapter_name": None,
        "hotspot_active": _detect_windows_hotspot(),
        "limits_note": "Standard-user local interface inspection only.",
    }

    if platform.system().lower() == "windows":
        try:
            ps_cmd = (
                "Get-NetIPConfiguration | Select-Object InterfaceAlias, "
                "@{N='IPv4Address';E={$_.IPv4Address | Select-Object IPAddress,PrefixLength}}, "
                "@{N='IPv4DefaultGateway';E={$_.IPv4DefaultGateway | Select-Object NextHop}} | "
                "ConvertTo-Json -Depth 4"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=6,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = parse_windows_ipconfig_json(proc.stdout)
                for k, v in parsed.items():
                    if v:
                        ctx[k] = v
        except Exception:
            pass

        try:
            wproc = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=4,
                shell=False,
            )
            if wproc.returncode == 0 and wproc.stdout:
                wifi = parse_netsh_wlan_interfaces(wproc.stdout)
                for k, v in wifi.items():
                    if v is not None:
                        ctx[k] = v
        except Exception:
            pass

    # Fallback interface / /24 subnet from psutil if gateway command gave partial data
    if not ctx["local_ip"]:
        ifaces = collect_network_interfaces()
        stats = psutil.net_if_stats()
        for iface in ifaces.get("interfaces", []):
            name = iface.get("name", "")
            st = stats.get(name)
            if st and st.isup:
                for ip_str in iface.get("ipv4", []):
                    try:
                        ip_obj = ipaddress.IPv4Address(ip_str)
                        if ip_obj.is_private and not ip_obj.is_loopback and not ip_obj.is_link_local:
                            ctx["local_ip"] = ip_str
                            ctx["interface_name"] = ctx["interface_name"] or name
                            ctx["subnet_cidr"] = ctx["subnet_cidr"] or str(ipaddress.IPv4Interface(f"{ip_str}/24").network)
                            break
                    except ValueError:
                        continue
            if ctx["local_ip"]:
                break

    if not ctx["adapter_name"] and ctx["interface_name"]:
        ctx["adapter_name"] = ctx["interface_name"]
    return ctx


def _query_team_cymru_asn(public_ip: str) -> Dict[str, Optional[str]]:
    """Query Team Cymru DNS BGP ASN/CC/ISP registry (IPv4 & IPv6 TXT, zero key, no commercial restriction)."""
    out: Dict[str, Optional[str]] = {"asn": None, "isp_org": None, "approx_country": None}
    try:
        ip_obj = ipaddress.ip_address(public_ip)
    except ValueError:
        return out

    if ip_obj.version == 4:
        qname = ".".join(reversed(str(ip_obj).split("."))) + ".origin.asn.cymru.com"
    else:
        nibbles = ".".join(reversed(ip_obj.exploded.replace(":", "")))
        qname = f"{nibbles}.origin6.asn.cymru.com"

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    try:
        answers = resolver.resolve(qname, "TXT")
        for rdata in answers:
            txt = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in rdata.strings)
            parts = [p.strip() for p in txt.split("|")]
            if len(parts) >= 3:
                asn_num = parts[0].split()[0]
                out["asn"] = f"AS{asn_num}" if asn_num.isdigit() else parts[0]
                out["approx_country"] = parts[2] or None
                if asn_num.isdigit():
                    as_ans = resolver.resolve(f"AS{asn_num}.asn.cymru.com", "TXT")
                    for ar in as_ans:
                        atxt = "".join(
                            s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in ar.strings
                        )
                        aparts = [p.strip() for p in atxt.split("|")]
                        if len(aparts) >= 5 and aparts[4]:
                            out["isp_org"] = aparts[4]
                            break
                break
    except Exception:
        pass
    return out


async def _query_rdap_fallback(client: httpx.AsyncClient, public_ip: str) -> Dict[str, Optional[str]]:
    """Query public RIR RDAP registry (ARIN bootstrap redirects to ARIN/RIPE/APNIC/LACNIC/AFRINIC)."""
    out: Dict[str, Optional[str]] = {"isp_org": None, "approx_country": None}
    try:
        res = await client.get(f"https://rdap.arin.net/registry/ip/{public_ip}", follow_redirects=True, timeout=4.0)
        if res.status_code == 200:
            data = res.json()
            out["isp_org"] = data.get("name") or data.get("handle")
            out["approx_country"] = data.get("country")
    except Exception:
        pass
    return out


async def observe_public_ip() -> str:
    """Observe outbound public IP via api64.ipify.org (or api.ipify.org fallback)."""
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            res = await client.get("https://api.ipify.org?format=json")
            if res.status_code == 200:
                return res.json().get("ip", "unknown")
    except Exception:
        pass
    return "unknown"


async def collect_public_internet_context(force_refresh: bool = False) -> Dict[str, Any]:
    """Collect local Wi-Fi/gateway context plus cached public IP, ASN/ISP, and registry country."""
    global _internet_cache_ts, _internet_cache_val

    local_ctx = collect_local_network_context()
    now_mono = time.monotonic()

    if not force_refresh and _internet_cache_val and (now_mono - _internet_cache_ts) < _INTERNET_CACHE_TTL_SECONDS:
        merged = dict(_internet_cache_val)
        merged.update(local_ctx)
        return merged

    public_ip: Optional[str] = None
    asn: Optional[str] = None
    isp_org: Optional[str] = None
    approx_country: Optional[str] = None
    sources: List[str] = []

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            res = await client.get("https://api64.ipify.org?format=json")
            if res.status_code == 200:
                cand = str(res.json().get("ip") or "").strip()
                ip_obj = ipaddress.ip_address(cand)
                if ip_obj.is_global:
                    public_ip = cand
                    sources.append("ipify")

            if public_ip:
                cymru = _query_team_cymru_asn(public_ip)
                asn = cymru.get("asn")
                isp_org = cymru.get("isp_org")
                approx_country = cymru.get("approx_country")
                if asn or isp_org:
                    sources.append("Team Cymru DNS")

                if not isp_org or not approx_country:
                    rdap = await _query_rdap_fallback(client, public_ip)
                    isp_org = isp_org or rdap.get("isp_org")
                    approx_country = approx_country or rdap.get("approx_country")
                    if rdap.get("isp_org") or rdap.get("approx_country"):
                        sources.append("RIR RDAP")
    except Exception:
        pass

    combined: Dict[str, Any] = {
        **local_ctx,
        "public_ip": public_ip,
        "asn": asn,
        "isp_org": isp_org,
        "approx_country": approx_country,
        "approx_region": None,
        "approx_city": None,
        "geo_disclaimer": GEO_DISCLAIMER,
        "lookup_source": " + ".join(sources) if sources else "Local adapter context only",
    }
    _internet_cache_val = dict(combined)
    _internet_cache_ts = now_mono
    return combined
