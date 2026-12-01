import uuid
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from backend.app.models.assets import Asset
from backend.app.models.auth import Organization, OrganizationMembership, User
from backend.app.models.detections import DetectionResult
from backend.app.models.events import SecurityEvent, ThreatIndicator


def _register_org(client: TestClient, email: str, org_name: str):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "Password123!",
            "full_name": "M06 Tester",
            "organization_name": org_name,
        },
    )
    assert reg.status_code == 200, reg.text
    data = reg.json()
    return {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": data["organizations"][0]["id"]}, data["organizations"][0]["id"]


def test_m06_ioc_normalization_dedup_scoring_and_isolation(client: TestClient, db_session):
    headers_a, org_a = _register_org(client, "m06_a@defense.org", "OrgM06A")
    headers_b, _org_b = _register_org(client, "m06_b@defense.org", "OrgM06B")

    # 1. Invalid IOC rejected with 422
    bad = client.post(
        "/api/v1/ip-intelligence/indicators",
        headers=headers_a,
        json={"indicator_value": "not-a-valid-hash", "indicator_type": "Hash"},
    )
    assert bad.status_code == 422

    # 2. Low-confidence / unsupported IOC -> UNCERTAIN (never marked CONFIRMED_THREAT)
    uncertain = client.post(
        "/api/v1/ip-intelligence/indicators",
        headers=headers_a,
        json={"indicator_value": "198.51.100.11", "confidence": 85},  # no description/reference/specific threat_type
    )
    assert uncertain.status_code == 200, uncertain.text
    assert uncertain.json()["reputation_tier"] == "UNCERTAIN"

    # 3. Confirmed multi-type IOCs (URL, Domain, Hash, IPv4) + dedup upsert
    confirmed_payload = {
        "indicator_value": "HTTPS://Evil.Example.com/payload.exe",
        "indicator_type": "URL",
        "threat_type": "Malware Distribution",
        "source": "abuse.ch URLhaus",
        "confidence": 92,
        "reference": "https://urlhaus.abuse.ch/url/123/",
        "description": "Verified malware dropper URL",
    }
    r1 = client.post("/api/v1/ip-intelligence/indicators", headers=headers_a, json=confirmed_payload)
    r2 = client.post("/api/v1/ip-intelligence/indicators", headers=headers_a, json=confirmed_payload)
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["id"] == r2.json()["id"]
    assert r2.json()["hit_count"] == 2
    assert r2.json()["reputation_tier"] == "CONFIRMED_THREAT"
    assert r2.json()["indicator_value"] == "https://evil.example.com/payload.exe"

    # 4. Hash lookup
    sha256_sample = "a" * 64
    h_res = client.post(
        "/api/v1/ip-intelligence/indicators",
        headers=headers_a,
        json={
            "indicator_value": sha256_sample.upper(),
            "indicator_type": "Hash",
            "threat_type": "Ransomware",
            "source": "MalwareBazaar",
            "confidence": 88,
            "reference": "https://bazaar.abuse.ch",
        },
    )
    assert h_res.status_code == 200
    assert h_res.json()["indicator_value"] == sha256_sample

    lk = client.post("/api/v1/ip-intelligence/lookup", headers=headers_a, json={"indicator_value": sha256_sample})
    assert lk.status_code == 200
    assert lk.json()["reputation_tier"] == "CONFIRMED_THREAT"
    assert lk.json()["is_stale"] is False

    # 5. Cross-tenant & Demo Mode isolation
    cross_lk = client.post("/api/v1/ip-intelligence/lookup", headers=headers_b, json={"indicator_value": sha256_sample})
    assert cross_lk.status_code == 200
    assert cross_lk.json()["match_count"] == 0
    assert cross_lk.json()["reputation_tier"] == "UNCERTAIN"

    org_obj = db_session.query(Organization).filter(Organization.id == org_a).first()
    org_obj.demo_mode_enabled = True
    db_session.commit()
    demo_list = client.get("/api/v1/ip-intelligence/indicators", headers=headers_a)
    assert demo_list.status_code == 200
    assert demo_list.json() == []


def test_m06_feed_ingestion_detection_integration_and_rbac(client: TestClient, db_session):
    headers, org_id = _register_org(client, "m06_feed@defense.org", "OrgM06Feed")

    # Viewer RBAC check
    v_reg = client.post(
        "/api/v1/auth/register",
        json={"email": "m06_viewer@defense.org", "password": "Password123!", "full_name": "Viewer", "organization_name": "TempV"},
    )
    v_tok = v_reg.json()["access_token"]
    v_user = db_session.query(User).filter(User.email == "m06_viewer@defense.org").first()
    db_session.add(OrganizationMembership(user_id=v_user.id, organization_id=org_id, role="Viewer"))
    db_session.commit()
    v_headers = {"Authorization": f"Bearer {v_tok}", "X-Organization-Id": org_id}

    assert client.post(
        "/api/v1/ip-intelligence/feeds/ingest",
        headers=v_headers,
        json={"feed_name": "TestFeed", "records": []},
    ).status_code == 403

    # Feed ingestion batch
    ingest = client.post(
        "/api/v1/ip-intelligence/feeds/ingest",
        headers=headers,
        json={
            "feed_name": "CustomOSINT",
            "records": [
                {"indicator_value": "203.0.113.200", "indicator_type": "IPv4", "threat_type": "C2", "confidence": 90, "reference": "https://osint.example/1"},
                {"indicator_value": "bad-domain.example", "indicator_type": "Domain", "threat_type": "Phishing", "confidence": 60, "reference": "https://osint.example/2"},
                {"indicator_value": "invalid-ip", "indicator_type": "IPv4", "confidence": 90},
            ],
        },
    )
    assert ingest.status_code == 200, ingest.text
    assert ingest.json()["records_upserted"] == 2
    assert ingest.json()["records_skipped"] == 1

    # Public feed failure handling (mocked network error -> FAILED run recorded, no crash)
    with patch("backend.app.core.threat_intel.service.httpx.AsyncClient.get", new=AsyncMock(side_effect=RuntimeError("offline"))):
        fail_run = client.post(
            "/api/v1/ip-intelligence/feeds/ingest",
            headers=headers,
            json={"feed_name": "feodo_tracker_ip", "public_feed_key": "feodo_tracker_ip"},
        )
        assert fail_run.status_code == 200
        assert fail_run.json()["status"] == "FAILED"
        assert "Feed fetch failed" in fail_run.json()["error_message"]

    # Event -> M06 IOC Match -> DetectionResult
    gen = client.post("/api/v1/sensors/generate-token", headers=headers, json={"name": "m06-sensor", "os_type": "Windows"})
    enr = client.post("/api/v1/sensors/enroll", json={"enrollment_token": gen.json()["enrollment_token"], "hostname": "win-m06", "os_type": "Windows", "os_version": "Windows 11"})
    sk = enr.json()["api_key"]

    tel = client.post(
        "/api/v1/sensors/telemetry",
        headers={"X-Sensor-Key": sk},
        json={
            "sensor_version": "1.2.0",
            "events": [
                {
                    "event_type": "outbound_conn",
                    "severity": "High",
                    "title": "Outbound connection to C2",
                    "description": "Socket to 203.0.113.200:443",
                    "destination_ip": "203.0.113.200",
                    "destination_port": 443,
                }
            ],
        },
    )
    assert tel.status_code == 200
    ti_dets = db_session.query(DetectionResult).filter(
        DetectionResult.organization_id == org_id,
        DetectionResult.title.like("Threat Intel Match%"),
    ).all()
    assert len(ti_dets) == 1

    # Vulnerability-Threat Context endpoint
    ctx = client.get("/api/v1/ip-intelligence/vulnerability-context", headers=headers)
    assert ctx.status_code == 200
