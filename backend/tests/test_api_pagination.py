from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from backend.app.models.assets import Asset
from backend.app.models.detections import DetectionResult
from backend.app.models.incidents import Incident
from backend.app.models.vulnerabilities import VulnerabilityFinding


def _register(client: TestClient, email: str, org_name: str):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword!123",
            "full_name": "Pagination Tester",
            "organization_name": org_name,
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    return {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}, org_id


def test_pagination_empty_large_isolation_and_invalid_params(client: TestClient, db_session):
    headers_a, org_a = _register(client, "page_a@defense.org", "PageOrgA")
    headers_b, org_b = _register(client, "page_b@defense.org", "PageOrgB")

    endpoints = [
        "/api/v1/assets",
        "/api/v1/vulnerabilities/findings",
        "/api/v1/incidents",
        "/api/v1/detections/alerts",
    ]

    # 1. Empty lists
    for ep in endpoints:
        r = client.get(ep, headers=headers_a)
        assert r.status_code == 200
        assert r.json() == []
        assert r.headers.get("X-Total-Count") == "0"
        assert r.headers.get("X-Has-More") == "false"

    # 2. Invalid parameters rejected (422)
    for ep in endpoints:
        assert client.get(f"{ep}?limit=0", headers=headers_a).status_code == 422
        assert client.get(f"{ep}?limit=201", headers=headers_a).status_code == 422
        assert client.get(f"{ep}?offset=-1", headers=headers_a).status_code == 422

    # 3. Seed 65 records in Org A + 5 in Org B across all 4 entities
    base_time = datetime.utcnow()
    asset_a = Asset(
        organization_id=org_a,
        hostname="page-anchor-a",
        os_family="Linux",
        asset_type="Server",
        last_seen=base_time,
    )
    db_session.add(asset_a)
    db_session.flush()

    for i in range(64):
        db_session.add(
            Asset(
                organization_id=org_a,
                hostname=f"host-a-{i:03d}",
                os_family="Linux",
                asset_type="Server",
                last_seen=base_time - timedelta(seconds=i + 1),
            )
        )
    for i in range(5):
        db_session.add(
            Asset(
                organization_id=org_b,
                hostname=f"host-b-{i:03d}",
                os_family="Linux",
                asset_type="Server",
                last_seen=base_time,
            )
        )

    for i in range(65):
        db_session.add(
            VulnerabilityFinding(
                organization_id=org_a,
                asset_id=asset_a.id,
                vuln_key=f"CVE-2026-{1000 + i}",
                component_key=f"pkg-{i}",
                cve_id=f"CVE-2026-{1000 + i}",
                finding_type="CVE",
                title=f"Vuln {i}",
                description=f"Desc {i}",
                severity="High",
                affected_product="openssl",
                match_confidence=95,
                match_classification="CONFIRMED",
                data_source="NVD",
                priority_score=float(100 - i),
                last_seen_at=base_time,
                is_demo=False,
            )
        )
        db_session.add(
            Incident(
                organization_id=org_a,
                title=f"Incident {i:03d}",
                description="Paginated incident",
                severity="Medium",
                status="New",
                created_at=base_time - timedelta(seconds=i),
                updated_at=base_time,
                is_demo=False,
            )
        )
        db_session.add(
            DetectionResult(
                organization_id=org_a,
                rule_name="TestRule",
                severity="High",
                title=f"Alert {i:03d}",
                description="Paginated alert",
                evidence_json="{}",
                timestamp=base_time - timedelta(seconds=i),
                is_demo=False,
            )
        )

    for i in range(5):
        db_session.add(
            Incident(
                organization_id=org_b,
                title=f"OrgB Incident {i}",
                description="Isolated",
                severity="Low",
                status="New",
                created_at=base_time,
                updated_at=base_time,
                is_demo=False,
            )
        )
        db_session.add(
            DetectionResult(
                organization_id=org_b,
                rule_name="TestRule",
                severity="Low",
                title=f"OrgB Alert {i}",
                description="Isolated",
                evidence_json="{}",
                timestamp=base_time,
                is_demo=False,
            )
        )
    db_session.commit()

    # 4. Verify page 1 (limit=50, offset=0) and page 2 (limit=50, offset=50)
    for ep in endpoints:
        p1 = client.get(f"{ep}?limit=50&offset=0", headers=headers_a)
        p2 = client.get(f"{ep}?limit=50&offset=50", headers=headers_a)
        assert p1.status_code == 200 and p2.status_code == 200
        assert p1.headers.get("X-Total-Count") == "65"
        assert p1.headers.get("X-Has-More") == "true"
        assert p2.headers.get("X-Total-Count") == "65"
        assert p2.headers.get("X-Has-More") == "false"
        ids1 = [item["id"] for item in p1.json()]
        ids2 = [item["id"] for item in p2.json()]
        assert len(ids1) == 50
        assert len(ids2) == 15
        assert set(ids1).isdisjoint(set(ids2))
