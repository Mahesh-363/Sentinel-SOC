import json
from unittest.mock import MagicMock

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from backend.app.models.auth import AuditLog
from backend.app.models.aws import AWSAccount, AWSFinding, AWSResource


def _register_org(client: TestClient, email: str, org_name: str):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword!123",
            "full_name": "AWS Admin",
            "organization_name": org_name,
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    return {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}, org_id


def _client_error(code: str, message: str = "AWS error"):
    return ClientError({"Error": {"Code": code, "Message": message}}, "AssumeRole")


def test_aws_sts_verify_and_full_readonly_scan_mocked(client: TestClient, db_session, monkeypatch):
    headers_a, org_a = _register_org(client, "aws_live_a@defense.org", "AWSLiveOrgA")
    headers_b, _org_b = _register_org(client, "aws_live_b@defense.org", "AWSLiveOrgB")

    # 1. Register account with ExternalId
    reg_res = client.post(
        "/api/v1/aws/accounts",
        headers=headers_a,
        json={
            "account_id": "111122223333",
            "account_name": "Prod ReadOnly",
            "role_arn": "arn:aws:iam::111122223333:role/SentinelSOCReadOnly",
            "external_id": "ext-sentinel-1234",
            "region": "us-east-1",
        },
    )
    assert reg_res.status_code == 200, reg_res.text
    acc_id = reg_res.json()["id"]
    assert reg_res.json()["connection_status"] == "UNVERIFIED"
    assert reg_res.json()["is_simulated"] is False

    # Reject admin role ARN
    admin_res = client.post(
        "/api/v1/aws/accounts",
        headers=headers_a,
        json={
            "account_id": "444455556666",
            "account_name": "Bad Admin",
            "role_arn": "arn:aws:iam::444455556666:role/AdministratorAccess",
            "external_id": "ext-1",
            "region": "us-east-1",
        },
    )
    assert admin_res.status_code == 422

    # Mock boto3 STS + Session clients
    assumed_sts = MagicMock()
    assumed_sts.get_caller_identity.return_value = {
        "Account": "111122223333",
        "Arn": "arn:aws:sts::111122223333:assumed-role/SentinelSOCReadOnly/SentinelSOC",
        "UserId": "AROA123456789:SentinelSOC",
    }

    ec2_mock = MagicMock()
    ec2_mock.describe_regions.return_value = {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "us-west-2"}]}

    gd_east = MagicMock()
    gd_east.list_detectors.return_value = {"DetectorIds": ["det-1"]}
    gd_east.list_findings.return_value = {"FindingIds": ["gd-f1"]}
    gd_east.get_findings.return_value = {
        "Findings": [
            {
                "Id": "gd-f1",
                "Type": "Recon:EC2/PortProbeUnprotectedPort",
                "Severity": 7.5,
                "Title": "Unprotected port probed",
                "Description": "EC2 instance probed on port 22",
                "Resource": {"InstanceDetails": {"InstanceId": "i-abc123"}},
            }
        ]
    }
    gd_west = MagicMock()
    gd_west.list_detectors.return_value = {"DetectorIds": []}

    sh_mock = MagicMock()
    sh_mock.get_findings.return_value = {
        "Findings": [
            {
                "Id": "sh-f1",
                "Types": ["Software and Configuration Checks/AWS Security Best Practices"],
                "Severity": {"Label": "HIGH"},
                "Description": "Security group allows 0.0.0.0/0 on 3389",
                "Resources": [{"Id": "sg-999"}],
                "Remediation": {"Recommendation": {"Text": "Restrict RDP CIDR"}},
            }
        ]
    }

    s3_mock = MagicMock()
    s3_mock.list_buckets.return_value = {"Buckets": [{"Name": "sentinel-public-bucket"}]}
    s3_mock.get_public_access_block.side_effect = _client_error("NoSuchPublicAccessBlockConfiguration", "No PAB")
    s3_mock.get_bucket_encryption.side_effect = _client_error("ServerSideEncryptionConfigurationNotFoundError", "No enc")
    s3_mock.get_bucket_acl.return_value = {"Grants": []}

    iam_mock = MagicMock()
    iam_mock.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}}
    iam_mock.get_account_password_policy.side_effect = _client_error("NoSuchEntity", "No policy")
    iam_mock.list_users.return_value = {"Users": [{"UserName": "ci-user", "Arn": "arn:aws:iam::111122223333:user/ci-user"}]}
    iam_mock.list_mfa_devices.return_value = {"MFADevices": []}

    class FakeTempSession:
        def client(self, service_name, region_name=None, config=None):
            if service_name == "sts":
                return assumed_sts
            if service_name == "ec2":
                return ec2_mock
            if service_name == "guardduty":
                return gd_east if region_name == "us-east-1" else gd_west
            if service_name == "securityhub":
                return sh_mock
            if service_name == "s3":
                return s3_mock
            if service_name == "iam":
                return iam_mock
            raise AssertionError(f"Unexpected boto3 service: {service_name}")

    base_sts = MagicMock()
    base_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIA_TEMP_KEY",
            "SecretAccessKey": "TEMP_SECRET",
            "SessionToken": "TEMP_TOKEN",
        }
    }

    monkeypatch.setattr("backend.app.core.aws_monitor.boto3.client", lambda svc, **kw: base_sts)
    monkeypatch.setattr("backend.app.core.aws_monitor.boto3.Session", lambda **kw: FakeTempSession())

    # 2. Cross-tenant verify/scan blocked
    assert client.post(f"/api/v1/aws/accounts/{acc_id}/verify", headers=headers_b).status_code == 404
    assert client.post(f"/api/v1/aws/accounts/{acc_id}/scan", headers=headers_b).status_code == 404

    # 3. Verify STS AssumeRole
    v_res = client.post(f"/api/v1/aws/accounts/{acc_id}/verify", headers=headers_a)
    assert v_res.status_code == 200, v_res.text
    assert v_res.json()["verified"] is True
    assert "assumed-role/SentinelSOCReadOnly" in v_res.json()["arn"]
    # Ensure ExternalId and inline read-only Policy were passed to sts.assume_role
    assume_kwargs = base_sts.assume_role.call_args.kwargs
    assert assume_kwargs["ExternalId"] == "ext-sentinel-1234"
    assert "Policy" in assume_kwargs

    # 4. Run full live read-only scan
    s_res = client.post(f"/api/v1/aws/accounts/{acc_id}/scan", headers=headers_a)
    assert s_res.status_code == 200, s_res.text
    scan_data = s_res.json()
    assert scan_data["status"] == "SUCCESS"
    assert scan_data["is_simulated"] is False
    # 1 GuardDuty + 1 SecurityHub + 2 S3 (PAB + Encryption) + 4 IAM (RootMFA, RootKeys, PasswordPolicy, UserMFA) = 8
    assert scan_data["live_findings_count"] == 8
    assert scan_data["resources_scanned"] == 2

    # 5. Verify live findings & resources persisted with is_simulated=False and tenant isolated
    findings_a = client.get("/api/v1/aws/findings", headers=headers_a).json()
    assert len(findings_a) == 8
    assert all(f["is_simulated"] is False for f in findings_a)
    assert client.get("/api/v1/aws/findings", headers=headers_b).json() == []

    # 6. Simulate ExpiredToken failure -> must NOT silently claim success
    base_sts.assume_role.side_effect = _client_error("ExpiredTokenException", "Token expired")
    fail_res = client.post(f"/api/v1/aws/accounts/{acc_id}/scan", headers=headers_a)
    assert fail_res.status_code == 401
    acct_obj = db_session.query(AWSAccount).filter(AWSAccount.id == acc_id).first()
    assert acct_obj.connection_status == "ERROR"
    assert acct_obj.last_scan_status == "FAILED"

    # 7. Audit logs recorded
    actions = {
        row.action
        for row in db_session.query(AuditLog).filter(AuditLog.organization_id == org_a).all()
    }
    assert {"INTEGRATION_ADDED", "AWS_ACCOUNT_VERIFIED", "AWS_SCAN_COMPLETED", "AWS_SCAN_FAILED"}.issubset(actions)


def test_aws_fixtures_load_cleanly_without_status_bug(client: TestClient):
    headers, _ = _register_org(client, "aws_fix@defense.org", "AWSFixOrg")
    res = client.post("/api/v1/aws/fixtures/load-all-fixtures", headers=headers)
    assert res.status_code == 200, res.text
    assert res.json()["fixtures_loaded"] == 4
    accs = client.get("/api/v1/aws/accounts", headers=headers).json()
    assert len(accs) == 1
    assert accs[0]["is_simulated"] is True
    assert accs[0]["connection_status"] == "SIMULATED"
