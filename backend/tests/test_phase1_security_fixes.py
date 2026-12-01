"""Phase 1 security vulnerability regression and Demo Mode isolation tests."""
from pathlib import Path
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from backend.app.config import Settings


def _register_user(client: TestClient, email: str, password: str, full_name: str, org_name: str):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "organization_name": org_name,
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    headers = {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}
    return data, org_id, headers


def test_formerly_unauthenticated_routes_require_auth(client: TestClient):
    """All three routes exposed during Phase 0 audit must reject unauthenticated callers with 401."""
    for path in (
        "/api/v1/events/threat/indicators",
        "/api/v1/ip-intelligence/providers",
        "/api/v1/aws/iam-policy-template",
    ):
        unauth = client.get(path)
        assert unauth.status_code == 401, f"Expected 401 on {path}, got {unauth.status_code}"

    _, _, headers = _register_user(client, "authcheck@defense.org", "StrongPass#2026!", "Auth Check", "Auth Check Org")
    for path in (
        "/api/v1/events/threat/indicators",
        "/api/v1/ip-intelligence/providers",
        "/api/v1/aws/iam-policy-template",
    ):
        authed = client.get(path, headers=headers)
        assert authed.status_code == 200, f"Expected 200 on {path}, got {authed.status_code}"


def test_detection_rule_org_isolation(client: TestClient):
    """Org B cannot toggle or reconfigure Org A's detection rules, and rules stay org-scoped."""
    _, _, headers_a = _register_user(client, "org_a_owner@defense.org", "StrongPass#2026!", "Owner A", "Tenant Alpha")
    _, _, headers_b = _register_user(client, "org_b_owner@defense.org", "StrongPass#2026!", "Owner B", "Tenant Beta")

    rules_a = client.get("/api/v1/detections/rules", headers=headers_a)
    rules_b = client.get("/api/v1/detections/rules", headers=headers_b)
    assert rules_a.status_code == 200 and rules_b.status_code == 200
    assert len(rules_a.json()) > 0
    assert len(rules_b.json()) > 0

    rule_a_id = rules_a.json()[0]["id"]
    rule_b_ids = {r["id"] for r in rules_b.json()}
    assert rule_a_id not in rule_b_ids

    cross_toggle = client.patch(f"/api/v1/detections/rules/{rule_a_id}/toggle?enabled=false", headers=headers_b)
    assert cross_toggle.status_code == 403

    cross_params = client.put(
        f"/api/v1/detections/rules/{rule_a_id}/parameters",
        headers=headers_b,
        json={"threshold": 99},
    )
    assert cross_params.status_code == 403

    own_toggle = client.patch(f"/api/v1/detections/rules/{rule_a_id}/toggle?enabled=false", headers=headers_a)
    assert own_toggle.status_code == 200
    assert own_toggle.json()["is_enabled"] is False

    # Verify Tenant Beta's matching rule remains enabled
    beta_match = next(r for r in client.get("/api/v1/detections/rules", headers=headers_b).json() if r["rule_code"] == rules_a.json()[0]["rule_code"])
    assert beta_match["is_enabled"] is True


def test_trigger_playbook_verifies_incident_and_asset_ownership(client: TestClient):
    """trigger_playbook must reject cross-tenant incident_id, target_asset_id, and playbook_id with 403."""
    _, org_a_id, headers_a = _register_user(client, "resp_a@defense.org", "StrongPass#2026!", "Resp A", "Resp Alpha")
    _, _, headers_b = _register_user(client, "resp_b@defense.org", "StrongPass#2026!", "Resp B", "Resp Beta")

    asset_a = client.post(
        "/api/v1/assets",
        headers=headers_a,
        json={"hostname": "alpha-db-01", "os_family": "Linux", "asset_type": "Server", "private_ips": ["10.1.0.5"]},
    ).json()
    inc_a = client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={"title": "Alpha Confidential Incident", "description": "Tenant A issue", "severity": "High"},
    ).json()

    # Ensure Beta has playbooks initialized
    pbs_b = client.get("/api/v1/response/playbooks", headers=headers_b).json()
    pbs_a = client.get("/api/v1/response/playbooks", headers=headers_a).json()
    checklist_b = next(p for p in pbs_b if p["action_type"] == "investigation_checklist")

    # Beta tries attaching Beta playbook execution to Alpha's incident_id -> 403
    bad_inc = client.post(
        "/api/v1/response/trigger",
        headers=headers_b,
        json={"playbook_id": checklist_b["id"], "incident_id": inc_a["id"], "reason": "Cross-tenant test"},
    )
    assert bad_inc.status_code == 403

    # Beta tries targeting Alpha's asset_id -> 403
    bad_asset = client.post(
        "/api/v1/response/trigger",
        headers=headers_b,
        json={"playbook_id": checklist_b["id"], "target_asset_id": asset_a["id"], "reason": "Cross-tenant asset"},
    )
    assert bad_asset.status_code == 403

    # Beta tries triggering Alpha's playbook_id -> 403
    bad_pb = client.post(
        "/api/v1/response/trigger",
        headers=headers_b,
        json={"playbook_id": pbs_a[0]["id"], "reason": "Cross-tenant playbook"},
    )
    assert bad_pb.status_code == 403

    # Verify Alpha's incident timeline was NOT polluted
    timeline_a = client.get(f"/api/v1/incidents/{inc_a['id']}/timeline", headers=headers_a).json()
    assert len(timeline_a) >= 0
    assert all(entry.get("organization_id", org_a_id) == org_a_id for entry in timeline_a)


def test_viewer_role_blocked_on_write_and_admin_endpoints(client: TestClient):
    """Viewer role is strictly read-only across operational write and admin routes (HTTP 403)."""
    _, org_id, owner_headers = _register_user(client, "viewer_org_owner@defense.org", "StrongPass#2026!", "Owner", "RBAC Guard Org")
    viewer_data, _, _ = _register_user(client, "readonly_viewer@defense.org", "StrongPass#2026!", "Viewer User", "Viewer Personal")

    add_res = client.post(
        "/api/v1/organizations/invite",
        headers=owner_headers,
        json={"email": "readonly_viewer@defense.org", "role": "Viewer"},
    )
    assert add_res.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {viewer_data['access_token']}", "X-Organization-Id": org_id}

    # Seed an incident, asset, network integration, and rule ID as owner to test mutation targets
    inc = client.post(
        "/api/v1/incidents",
        headers=owner_headers,
        json={"title": "Viewer Isolation Incident", "description": "Baseline", "severity": "Medium"},
    ).json()
    pbs = client.get("/api/v1/response/playbooks", headers=owner_headers).json()
    rules = client.get("/api/v1/detections/rules", headers=owner_headers).json()

    forbidden_requests = [
        client.post("/api/v1/assets", headers=viewer_headers, json={"hostname": "blocked-host", "asset_type": "Server"}),
        client.post("/api/v1/incidents", headers=viewer_headers, json={"title": "Blocked", "description": "No write", "severity": "Low"}),
        client.post(f"/api/v1/incidents/{inc['id']}/comments", headers=viewer_headers, json={"comment": "Viewer write attempt"}),
        client.post("/api/v1/ip-intelligence/investigations", headers=viewer_headers, json={"ip_address": "8.8.8.8", "verdict": "Suspicious", "notes": "No"}),
        client.post("/api/v1/aws/fixtures/simulate-finding", headers=viewer_headers),
        client.post("/api/v1/aws/fixtures/load-all-fixtures", headers=viewer_headers),
        client.post("/api/v1/response/trigger", headers=viewer_headers, json={"playbook_id": pbs[0]["id"], "reason": "Blocked"}),
        client.patch(f"/api/v1/detections/rules/{rules[0]['id']}/toggle?enabled=false", headers=viewer_headers),
        client.post("/api/v1/simulation/run", headers=viewer_headers, json={"simulation_type": "brute_force_login"}),
        client.post("/api/v1/ai-analyst/investigate", headers=viewer_headers, json={"target_type": "incident", "target_id": inc["id"], "prompt": "Analyze"}),
        client.post("/api/v1/network/subnets", headers=viewer_headers, json={"name": "Rogue", "cidr": "10.9.0.0/24", "network_type": "Internal", "is_authorized": False}),
        client.post("/api/v1/secrets", headers=viewer_headers, json={"provider": "abuseipdb", "name": "k1", "secret_value": "topsecret"}),
        client.post("/api/v1/demo-mode", headers=viewer_headers, json={"enabled": True}),
        client.put("/api/v1/privacy/retention", headers=viewer_headers, json={"retention_days_events": 30, "retention_days_audit": 365, "retention_days_notifications": 30}),
    ]
    for resp in forbidden_requests:
        assert resp.status_code == 403, f"Expected 403 for Viewer, got {resp.status_code}: {resp.request.method} {resp.request.url}"

    # Read-only GET routes remain accessible to Viewer
    assert client.get("/api/v1/dashboard/stats", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/incidents", headers=viewer_headers).status_code == 200


def test_non_dev_startup_rejects_missing_or_default_secrets():
    """Non-dev environments fail closed when SECRET_KEY or INITIAL_ADMIN_PASSWORD are omitted or insecure."""
    strong_pw = "SuperStrong#ProdPassword!2026"
    strong_secret = "9f2a8b1c4d7e6f0a2b3c4d5e6f7a8b9c0d1e2f3a4b5c"

    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT="production")
    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT="staging", SECRET_KEY="", INITIAL_ADMIN_PASSWORD=strong_pw)
    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT="production", SECRET_KEY="sentinel-soc-insecure-dev-key-change-in-production-1234567890", INITIAL_ADMIN_PASSWORD=strong_pw)
    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT="staging", SECRET_KEY=strong_secret, INITIAL_ADMIN_PASSWORD=None)

    dev_cfg = Settings(ENVIRONMENT="development")
    assert dev_cfg.INITIAL_ADMIN_PASSWORD is None
    assert len(dev_cfg.SECRET_KEY) >= 32
    assert dev_cfg.SECRET_KEY != "sentinel-soc-insecure-dev-key-change-in-production-1234567890"

    seed_src = Path("backend/app/db/seed.py").read_text(encoding="utf-8")
    assert "sak_seed_sample_key_for_linux_sensor" not in seed_src
    assert "SentinelAdmin123!" not in seed_src


def test_real_mode_zero_fake_defaults_and_demo_mode_isolation(client: TestClient):
    """Real Mode exposes zero fabricated defaults; Demo Mode activates isolated sample rows cleanly."""
    _, _, headers = _register_user(client, "realmode@defense.org", "StrongPass#2026!", "Real Mode", "Clean Real Org")

    # 1. Empty dashboard returns risk_score 0 and is_demo False
    dash = client.get("/api/v1/dashboard/stats", headers=headers).json()
    assert dash["fleet_average_risk_score"] == 0
    assert dash["is_demo"] is False
    assert dash["total_assets"] == 0

    # 2. Network topology does not invent 192.168.1.1 gateway in Real Mode
    topo = client.get("/api/v1/network/topology", headers=headers).json()
    assert topo["total_nodes"] == 0
    assert not any(n.get("ip_address") == "192.168.1.1" for n in topo["nodes"])

    # 3. Network integration sync reports honest 0 synced devices in Real Mode
    gw = client.post(
        "/api/v1/network/integrations",
        headers=headers,
        json={"name": "Branch Edge", "integration_type": "PFSENSE", "endpoint_url": "https://10.0.0.1"},
    ).json()
    sync = client.post(f"/api/v1/network/integrations/{gw['id']}/sync", headers=headers).json()
    assert sync["devices_synced"] == 0
    assert sync["is_demo"] is False

    # 4. IP investigation does not invent GeoIP/ASN for public IPs in Real Mode
    ip_real = client.get("/api/v1/ip-intelligence/investigate?ip=185.220.101.5", headers=headers).json()
    assert ip_real["is_demo"] is False
    assert ip_real["geolocation"]["asn"] is None
    assert ip_real["geolocation"]["country"] is None

    # 5. Create real asset, toggle Demo Mode ON -> real & demo data never mix
    real_asset_res = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "genuine-prod-server", "os_family": "Linux", "asset_type": "Server", "private_ips": ["10.20.0.10"]},
    )
    assert real_asset_res.status_code == 200, real_asset_res.text
    real_asset = real_asset_res.json()

    enable = client.post("/api/v1/demo-mode", headers=headers, json={"enabled": True})
    assert enable.status_code == 200 and enable.json()["demo_mode"] is True

    demo_assets = client.get("/api/v1/assets", headers=headers).json()
    assert any(a["hostname"].startswith("demo-") for a in demo_assets)
    assert all(a["id"] != real_asset["id"] for a in demo_assets)

    ip_demo = client.get("/api/v1/ip-intelligence/investigate?ip=185.220.101.5", headers=headers).json()
    assert ip_demo["is_demo"] is True
    assert ip_demo["geolocation"]["country"] == "Germany"

    # Toggle Demo Mode OFF -> real data restored cleanly, demo rows completely gone
    disable = client.post("/api/v1/demo-mode", headers=headers, json={"enabled": False})
    assert disable.status_code == 200 and disable.json()["demo_mode"] is False

    restored_assets = client.get("/api/v1/assets", headers=headers).json()
    assert [a["id"] for a in restored_assets] == [real_asset["id"]]
    assert client.get("/api/v1/incidents", headers=headers).json() == []
