"""Comprehensive Milestone 3.3 unit & integration tests for Windows 11 sensor M03/M04 (zero live LAN sweeps)."""
import json
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

import sys

SENSOR_PKG_ROOT = str(Path(__file__).resolve().parents[2] / "sensor")
if SENSOR_PKG_ROOT not in sys.path:
    sys.path.insert(0, SENSOR_PKG_ROOT)

from sentinel_sensor.collectors.discovery import parse_arp_output  # noqa: E402
from sentinel_sensor.collectors.network import (  # noqa: E402
    GEO_DISCLAIMER,
    collect_public_internet_context,
    parse_netsh_wlan_interfaces,
    parse_windows_ipconfig_json,
)
from sentinel_sensor.collectors.scanner import (  # noqa: E402
    SafeNetworkScanner,
    _probe_safe_ports,
    parse_mdns_dns_labels,
    parse_ssdp_response,
    validate_scan_request,
)
from sentinel_sensor.data.oui_lookup import is_mac_locally_administered, lookup_oui_vendor  # noqa: E402
from sentinel_sensor.service import SentinelSensorService  # noqa: E402
from sentinel_sensor.storage import LocalBufferStorage  # noqa: E402


def test_offline_ieee_oui_and_randomized_mac_handling():
    # Official IEEE Raspberry Pi Trading Ltd OUI
    pi_oui = lookup_oui_vendor("d8-3a-dd-11-22-33")
    assert pi_oui["mac_address"] == "D8:3A:DD:11:22:33"
    assert pi_oui["mac_is_randomized"] is False
    assert pi_oui["vendor"] is not None and "Raspberry Pi" in pi_oui["vendor"]

    # Locally-administered / randomized MACs (bit 1 of first octet set: 02, 06, 0A, 0E, D2, etc.)
    for rmac in ("02:aa:bb:cc:dd:ee", "da-3a-dd-11-22-33", "06:11:22:33:44:55"):
        assert is_mac_locally_administered(rmac) is True
        res = lookup_oui_vendor(rmac)
        assert res["mac_is_randomized"] is True
        assert res["vendor"] is None

    # Broadcast / malformed rejected cleanly
    assert lookup_oui_vendor("FF:FF:FF:FF:FF:FF")["mac_address"] is None
    assert lookup_oui_vendor("not-a-mac")["mac_address"] is None


def test_windows_arp_netsh_and_ipconfig_fixture_parsers():
    arp_fixture = """
Interface: 192.168.50.102 --- 0x10
  Internet Address      Physical Address      Type
  192.168.50.1          00-11-22-33-44-55     dynamic
  192.168.50.45         d8-3a-dd-11-22-33     dynamic
  192.168.50.60         02-aa-bb-cc-dd-ee     dynamic
  192.168.50.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.251           01-00-5e-00-00-fb     static
  169.254.10.5          00-15-5d-01-02-03     dynamic
"""
    devices = parse_arp_output(arp_fixture, gateway_ip="192.168.50.1", subnet_cidr="192.168.50.0/24")
    ips = [d["ip_address"] for d in devices]
    assert ips == ["192.168.50.1", "192.168.50.45", "192.168.50.60"]

    gw = devices[0]
    assert gw["device_type"] == "Router"
    assert gw["device_confidence"] >= 90

    pi = devices[1]
    assert "Raspberry Pi" in (pi["vendor"] or "")
    assert pi["mac_is_randomized"] is False

    phone = devices[2]
    assert phone["mac_is_randomized"] is True
    assert phone["vendor"] is None

    ipconfig_fixture = json.dumps([
        {
            "InterfaceAlias": "Ethernet",
            "IPv4Address": None,
            "IPv4DefaultGateway": None,
        },
        {
            "InterfaceAlias": "Wi-Fi",
            "IPv4Address": {"IPAddress": "192.168.50.102", "PrefixLength": 24},
            "IPv4DefaultGateway": {"NextHop": "192.168.50.1"},
        },
    ])
    ipcfg = parse_windows_ipconfig_json(ipconfig_fixture)
    assert ipcfg["interface_name"] == "Wi-Fi"
    assert ipcfg["gateway_ip"] == "192.168.50.1"
    assert ipcfg["subnet_cidr"] == "192.168.50.0/24"

    wlan_fixture = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    State                  : connected
    SSID                   : HomeSecNet
    AP BSSID               : aa:bb:cc:dd:ee:01
    Authentication         : WPA2-Personal
    Signal                 : 88%
"""
    wifi = parse_netsh_wlan_interfaces(wlan_fixture)
    assert wifi["wifi_ssid"] == "HomeSecNet"
    assert wifi["wifi_bssid_masked"] == "aa:bb:cc:**:**:01"
    assert wifi["wifi_security"] == "WPA2-Personal"
    assert wifi["wifi_signal_percent"] == 88

    blocked_wlan = "Querying Wi-Fi location requires location permission in Windows Settings."
    wifi_blocked = parse_netsh_wlan_interfaces(blocked_wlan)
    assert wifi_blocked["wifi_ssid"] is None
    assert "location" in wifi_blocked["limits_note"].lower()


@pytest.mark.asyncio
async def test_public_internet_context_cymru_rdap_and_geo_disclaimer(monkeypatch):
    monkeypatch.setattr(
        "sentinel_sensor.collectors.network.collect_local_network_context",
        lambda: {
            "interface_name": "Wi-Fi",
            "local_ip": "192.168.50.102",
            "gateway_ip": "192.168.50.1",
            "subnet_cidr": "192.168.50.0/24",
            "wifi_ssid": "HomeSecNet",
            "wifi_bssid_masked": "aa:bb:cc:**:**:01",
            "wifi_security": "WPA2-Personal",
            "wifi_signal_percent": 85,
            "adapter_name": "Wi-Fi",
            "hotspot_active": False,
            "limits_note": "Standard-user local inspection.",
        },
    )

    class _FakeResp:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._data = data

        def json(self):
            return self._data

    class _FakeAsyncClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def get(self, url, **_kw):
            if "ipify" in url:
                return _FakeResp(200, {"ip": "151.101.1.69"})
            return _FakeResp(404, {})

    class _FakeRData:
        def __init__(self, txt):
            self.strings = [txt.encode("utf-8")]

    class _FakeResolver:
        lifetime = 3.0

        def resolve(self, qname, qtype):
            if qname.endswith("origin.asn.cymru.com"):
                return [_FakeRData("54113 | 151.101.0.0/16 | US | arin | 2011-11-15")]
            if qname.startswith("AS54113"):
                return [_FakeRData("54113 | US | arin | 2011-11-15 | FASTLY, US")]
            return []

    monkeypatch.setattr("sentinel_sensor.collectors.network.httpx.AsyncClient", _FakeAsyncClient)
    monkeypatch.setattr("sentinel_sensor.collectors.network.dns.resolver.Resolver", _FakeResolver)

    ctx = await collect_public_internet_context(force_refresh=True)
    assert ctx["public_ip"] == "151.101.1.69"
    assert ctx["asn"] == "AS54113"
    assert ctx["isp_org"] == "FASTLY, US"
    assert ctx["approx_country"] == "US"
    assert ctx["approx_city"] is None
    assert ctx["geo_disclaimer"] == GEO_DISCLAIMER
    assert ctx["wifi_ssid"] == "HomeSecNet"


def test_scanner_guardrails_refuse_no_consent_public_oversized_and_out_of_scope():
    scanner = SafeNetworkScanner()

    # Missing consent refused
    with pytest.raises(ValueError, match="consent_id"):
        validate_scan_request("192.168.50.0/24", ["192.168.50.0/24"], None)

    # Empty allowed_cidrs or out of scope refused
    with pytest.raises(ValueError, match="allowed_cidrs"):
        validate_scan_request("192.168.50.0/24", [], "consent-1")
    with pytest.raises(ValueError, match="allowed_cidrs"):
        validate_scan_request("192.168.50.0/24", ["192.168.1.0/24"], "consent-1")

    # Public, CGNAT, loopback, link-local, oversized RFC1918, malformed refused
    for bad in ("8.8.8.0/24", "100.64.0.0/24", "127.0.0.0/24", "169.254.1.0/24", "192.168.0.0/16", "bad;cmd", "2001:db8::/64"):
        with pytest.raises(ValueError):
            scanner.run_consented_scan(
                target_cidr=bad,
                allowed_cidrs=[bad, "192.168.0.0/16"],
                consent_id="consent-1",
            )


def test_consented_scan_fixtures_mdns_ssdp_loopback_ports_and_abort(monkeypatch):
    # Parse anonymized mDNS & SSDP packets
    mdns_raw = b"\x00\x00\x84\x00\x00\x00\x00\x01livingroom-tv.local\x00_googlecast._tcp"
    labels = parse_mdns_dns_labels(mdns_raw)
    assert "livingroom-tv.local" in labels
    assert "_googlecast._tcp" in labels

    ssdp_raw = "HTTP/1.1 200 OK\r\nSERVER: Roku/12.5 UPnP/1.0\r\nUSN: uuid:roku-123\r\n"
    ssdp = parse_ssdp_response(ssdp_raw)
    assert "Roku" in ssdp["server"]

    # Local loopback TCP socket test on ephemeral localhost port (zero external traffic)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    bound_port = srv.getsockname()[1]
    try:
        found = _probe_safe_ports("127.0.0.1", [(bound_port, "TestTCP")])
        assert found == [{"port": bound_port, "service": "TestTCP"}]
    finally:
        srv.close()

    # Mock OS/network side of run_consented_scan over 192.168.50.0/29 (8 hosts max)
    monkeypatch.setattr(
        "sentinel_sensor.collectors.scanner.collect_local_network_context",
        lambda: {"gateway_ip": "192.168.50.1", "subnet_cidr": "192.168.50.0/29", "interface_name": "Wi-Fi", "wifi_ssid": "HomeSecNet", "hotspot_active": False},
    )
    monkeypatch.setattr("sentinel_sensor.collectors.scanner._ping_host", lambda ip: ip in ("192.168.50.1", "192.168.50.4"))
    monkeypatch.setattr(
        "sentinel_sensor.collectors.scanner.subprocess.check_output",
        lambda *_a, **_kw: "  192.168.50.1 00-11-22-33-44-55 dynamic\n  192.168.50.4 d8-3a-dd-aa-bb-cc dynamic\n",
    )
    monkeypatch.setattr("sentinel_sensor.collectors.scanner._discover_mdns_neighbors", lambda: {"192.168.50.4": ["pi-nas.local", "_ssh._tcp"]})
    monkeypatch.setattr("sentinel_sensor.collectors.scanner._discover_ssdp_neighbors", lambda: {"192.168.50.4": "Linux/5.15 UPnP/1.0"})
    monkeypatch.setattr("sentinel_sensor.collectors.scanner.socket.gethostbyaddr", lambda _ip: (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(
        "sentinel_sensor.collectors.scanner._probe_safe_ports",
        lambda ip, _ports, stop_event=None: [{"port": 23, "service": "Telnet"}, {"port": 21, "service": "FTP"}] if ip == "192.168.50.4" else [{"port": 443, "service": "HTTPS"}],
    )

    res = SafeNetworkScanner().run_consented_scan(
        target_cidr="192.168.50.0/29",
        allowed_cidrs=["192.168.50.0/24"],
        consent_id="consent-1",
        rate_limit_hosts_per_sec=999,  # Clamped to 25
        scan_ports=True,
        scan_run_id="run-1",
        command_id="cmd-1",
    )
    assert res["status"] == "COMPLETED"
    assert res["rate_limit_applied"] == 25
    assert len(res["devices"]) == 2
    assert len(res["findings"]) == 2
    assert any(f["severity"] == "High" and "Telnet" in f["title"] for f in res["findings"])
    assert any(f["severity"] == "Medium" and "FTP" in f["title"] for f in res["findings"])

    # Verify stop_event triggers clean abort
    ev = threading.Event()
    ev.set()
    aborted = SafeNetworkScanner().run_consented_scan(
        target_cidr="192.168.50.0/29",
        allowed_cidrs=["192.168.50.0/24"],
        consent_id="consent-1",
        stop_event=ev,
    )
    assert aborted["status"] == "ABORTED"


@pytest.mark.asyncio
async def test_sensor_offline_scan_buffer_and_command_scope_enforcement(tmp_path: Path, monkeypatch):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        yaml.safe_dump({
            "server": {"url": "http://127.0.0.1:9999", "timeout_seconds": 60},
            "auth": {"sensor_id": "s-1", "api_key": "sak_test_key"},
            "buffer": {"db_path": str(tmp_path / "buf.db"), "max_buffered_events": 100},
            "logging": {"file_path": str(tmp_path / "sensor.log")},
        }),
        encoding="utf-8",
    )

    svc = SentinelSensorService(str(cfg_file))
    svc.permissions = {"allow_network_discovery": True}
    svc.scan_scope = {"allowed_cidrs": ["192.168.50.0/24"]}

    acks = []

    async def _fake_ack(cmd_id, action, status="SUCCESS", details=None):
        acks.append((cmd_id, action, status, details))
        return {"success": True}

    monkeypatch.setattr(svc.client, "acknowledge_command", _fake_ack)

    # 1. Command targeting out-of-scope CIDR MUST be refused before running scanner
    await svc._handle_dispatched_command({
        "id": "cmd-bad",
        "action": "RUN_NETWORK_SCAN",
        "params": {"target_cidr": "192.168.99.0/24", "consent_id": "con-1"},
    })
    assert acks[-1][0] == "cmd-bad" and acks[-1][2] == "FAILED"

    # 2. Valid in-scope scan succeeds offline (transient error buffers scan result locally)
    monkeypatch.setattr(
        "sentinel_sensor.service.SafeNetworkScanner.run_consented_scan",
        lambda *_a, **_kw: {
            "scan_run_id": "run-ok",
            "command_id": "cmd-ok",
            "consent_id": "con-1",
            "target_cidr": "192.168.50.0/24",
            "status": "COMPLETED",
            "completed_at": "2026-11-28T11:00:00Z",
            "devices": [],
            "findings": [],
        },
    )

    async def _fake_inet():
        return {"public_ip": "151.101.1.69", "geo_disclaimer": GEO_DISCLAIMER}

    async def _fake_upload_fail(_payload):
        return {"success": False, "status_code": 0, "permanent_reject": False, "error": "Offline"}

    monkeypatch.setattr("sentinel_sensor.service.collect_public_internet_context", _fake_inet)
    monkeypatch.setattr(svc.client, "send_network_scan_result", _fake_upload_fail)

    await svc._handle_dispatched_command({
        "id": "cmd-ok",
        "action": "RUN_NETWORK_SCAN",
        "params": {"target_cidr": "192.168.50.0/24", "consent_id": "con-1", "scan_run_id": "run-ok"},
    })

    # Scan result buffered cleanly + recorded in local_scan_history
    assert len(svc.storage.list_local_scans()) == 1
    assert len(svc.storage.get_pending_batch(event_type="network_scan_result")) == 1
    assert len(svc.storage.get_pending_batch(event_type="security_event")) == 0
    await svc.client.close()


def test_ipv6_team_cymru_asn_resolution(monkeypatch):
    from sentinel_sensor.collectors.network import _query_team_cymru_asn

    seen_queries = []

    class _FakeRData:
        def __init__(self, txt):
            self.strings = [txt.encode("utf-8")]

    class _FakeResolver:
        lifetime = 3.0

        def resolve(self, qname, qtype):
            seen_queries.append(qname)
            if qname.endswith(".origin6.asn.cymru.com"):
                return [_FakeRData("24560 | 2406:7400::/32 | IN | apnic | 2012-01-01")]
            if qname.startswith("AS24560."):
                return [_FakeRData("24560 | IN | apnic | 2012-01-01 | Example Broadband, IN")]
            return []

    monkeypatch.setattr("sentinel_sensor.collectors.network.dns.resolver.Resolver", _FakeResolver)
    res = _query_team_cymru_asn("2406:7400:43:71b8:1957:b263:cb3:a08a")
    assert any(q.endswith(".origin6.asn.cymru.com") for q in seen_queries)
    assert res["asn"] == "AS24560"
    assert res["approx_country"] == "IN"
    assert "Example Broadband" in (res["isp_org"] or "")
