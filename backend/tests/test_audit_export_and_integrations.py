"""Tests for paginated/filtered audit logs, audit log CSV/JSON export, and per-org integration health."""
import json
from fastapi.testclient import TestClient

from backend.app.models.auth import EncryptedSecret
from backend.app.models.aws import AWSAccount


def _register_and_login(client: TestClient, email: str, org_name: str):
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongAuditPass!1234",
            "full_name": "Audit Tester",
            "organization_name": org_name,
        },
    )
    assert r.status_code == 200, r.text
    data = r.json()
    org_id = data["organizations"][0]["id"]
    headers = {
        "Authorization": f"Bearer {data['access_token']}",
        "X-Organization-Id": org_id,
    }
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200, me.text
    return headers, org_id, me.json()["id"]


def test_audit_logs_pagination_filtering_and_exports(client: TestClient):
    headers, _org_id, _uid = _register_and_login(client, "audit_export@defense.org", "AuditExportOrg")

    # Trigger a couple of auditable actions (asset creation + demo mode toggle)
    assert client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "audit-host-1", "os_family": "Linux", "asset_type": "Server"},
    ).status_code == 200
    assert client.post("/api/v1/demo-mode", headers=headers, json={"enabled": True}).status_code == 200

    all_logs = client.get("/api/v1/admin/audit-logs?limit=50&offset=0", headers=headers)
    assert all_logs.status_code == 200, all_logs.text
    rows = all_logs.json()
    assert len(rows) >= 2

    page_two = client.get("/api/v1/admin/audit-logs?limit=1&offset=1", headers=headers)
    assert page_two.status_code == 200
    assert len(page_two.json()) == 1
    assert page_two.json()[0]["id"] == rows[1]["id"]

    # CSV export
    csv_resp = client.get("/api/v1/reports/audit-logs/csv", headers=headers)
    assert csv_resp.status_code == 200, csv_resp.text
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "Audit ID,Timestamp,User Email" in csv_resp.text

    # JSON export
    json_resp = client.get("/api/v1/reports/audit-logs/json", headers=headers)
    assert json_resp.status_code == 200, json_resp.text
    exported = json.loads(json_resp.text)
    assert isinstance(exported, list)
    assert any(item["action"] == "REPORT_EXPORTED" for item in exported)


def test_admin_integrations_reports_per_org_vault_and_aws(client: TestClient, db_session):
    headers, org_id, uid = _register_and_login(client, "org_integ@defense.org", "OrgIntegOrg")

    db_session.add(
        EncryptedSecret(
            organization_id=org_id,
            provider="abuseipdb",
            name="ABUSEIPDB_API_KEY",
            encrypted_value="enc:dummy",
            key_hint="...1234",
            created_by_user_id=uid,
        )
    )
    db_session.add(
        AWSAccount(
            organization_id=org_id,
            account_id="123456789012",
            account_name="Staging-AWS",
            role_arn="arn:aws:iam::123456789012:role/SentinelReadOnly",
            region="ap-south-1",
            is_active=True,
            is_demo=False,
        )
    )
    db_session.commit()

    resp = client.get("/api/v1/admin/integrations", headers=headers)
    assert resp.status_code == 200, resp.text
    items = {item["id"]: item for item in resp.json()["integrations"]}
    assert items["abuseipdb"]["org_configured"] is True
    assert items["abuseipdb"]["status"] == "ONLINE (ORG VAULT)"
    assert items["aws_assume_role"]["org_configured"] is True
    assert items["aws_assume_role"]["org_account_count"] == 1
