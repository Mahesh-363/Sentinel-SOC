"""Read-only AWS cloud security monitoring via STS AssumeRole (boto3).

Enforces least-privilege read-only access using temporary STS credentials,
explicit ExternalId, and an inline read-only STS session policy. Never stores
AWS access keys or secret keys and never performs write operations.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from sqlalchemy.orm import Session

from backend.app.models.aws import AWSAccount, AWSFinding, AWSResource

logger = logging.getLogger("sentinel.aws_monitor")

_BOTO_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "standard"},
    connect_timeout=10,
    read_timeout=20,
)

# Inline STS session policy: intersects with the customer IAM role to guarantee
# read-only enforcement at the AWS STS boundary even if the role is over-privileged.
READ_ONLY_SESSION_POLICY: Dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SentinelSTSAndRegionDiscovery",
            "Effect": "Allow",
            "Action": [
                "sts:GetCallerIdentity",
                "ec2:DescribeRegions",
            ],
            "Resource": "*",
        },
        {
            "Sid": "SentinelReadOnlyGuardDutyAndSecurityHub",
            "Effect": "Allow",
            "Action": [
                "guardduty:Get*",
                "guardduty:List*",
                "securityhub:Get*",
                "securityhub:List*",
            ],
            "Resource": "*",
        },
        {
            "Sid": "SentinelReadOnlyS3AndIAM",
            "Effect": "Allow",
            "Action": [
                "s3:ListAllMyBuckets",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetBucketEncryption",
                "s3:GetBucketAcl",
                "s3:GetBucketLocation",
                "iam:GetAccountSummary",
                "iam:GetAccountPasswordPolicy",
                "iam:ListUsers",
                "iam:ListMFADevices",
            ],
            "Resource": "*",
        },
    ],
}

_BLOCKED_ROLE_NAME_FRAGMENTS = ("administratoraccess", "poweruseraccess")


class AWSMonitorError(Exception):
    """Structured error raised when AWS verification or scanning fails."""

    def __init__(self, message: str, *, code: str = "AWS_ERROR", status_code: int = 502):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


def _safe_aws_error(exc: Exception) -> Tuple[str, str, int]:
    """Map botocore exceptions to safe, non-secret error messages and HTTP status codes."""
    if isinstance(exc, NoCredentialsError):
        return (
            "No base AWS STS credentials are configured on this server to call sts:AssumeRole.",
            "NO_BASE_CREDENTIALS",
            503,
        )
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        code = err.get("Code", "ClientError")
        msg = err.get("Message", str(exc))
        if code in ("ExpiredToken", "ExpiredTokenException"):
            return (f"AWS temporary STS token expired ({code}): {msg}", code, 401)
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return (f"AWS access denied ({code}): {msg}", code, 403)
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return (f"AWS API throttled ({code}); retry shortly.", code, 429)
        if code in ("InvalidClientTokenId", "SignatureDoesNotMatch"):
            return (f"Invalid AWS STS credentials ({code}).", code, 401)
        return (f"AWS API error ({code}): {msg}", code, 502)
    if isinstance(exc, BotoCoreError):
        return (f"AWS SDK transport error: {exc}", "BOTOCORE_ERROR", 502)
    return (str(exc), "AWS_ERROR", 502)


def _validate_account_for_live_assume(account: AWSAccount) -> None:
    if not account.external_id or not account.external_id.strip():
        raise AWSMonitorError(
            "An explicit External ID is required for cross-account STS AssumeRole.",
            code="EXTERNAL_ID_REQUIRED",
            status_code=422,
        )
    role_lower = (account.role_arn or "").lower()
    if ":root" in role_lower or any(frag in role_lower for frag in _BLOCKED_ROLE_NAME_FRAGMENTS):
        raise AWSMonitorError(
            "Root or administrator IAM role ARNs are prohibited. Use a least-privilege read-only role.",
            code="ADMIN_ROLE_PROHIBITED",
            status_code=422,
        )


def assume_read_only_session(
    account: AWSAccount,
    *,
    sts_client_factory: Optional[Callable[..., Any]] = None,
    session_factory: Optional[Callable[..., Any]] = None,
) -> Tuple[Any, Dict[str, Any]]:
    """Assume the configured read-only IAM role using STS + ExternalId and verify identity."""
    _validate_account_for_live_assume(account)
    make_sts = sts_client_factory or (
        lambda region: boto3.client("sts", region_name=region, config=_BOTO_CONFIG)
    )
    make_session = session_factory or (
        lambda **kwargs: boto3.Session(**kwargs)
    )

    try:
        sts = make_sts(account.region)
        assumed = sts.assume_role(
            RoleArn=account.role_arn,
            RoleSessionName=f"SentinelSOC-{account.organization_id[:8]}",
            ExternalId=account.external_id.strip(),
            DurationSeconds=900,
            Policy=json.dumps(READ_ONLY_SESSION_POLICY),
        )
        creds = assumed["Credentials"]
        temp_session = make_session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=account.region,
        )
        identity = temp_session.client("sts", config=_BOTO_CONFIG).get_caller_identity()
    except AWSMonitorError:
        raise
    except Exception as exc:
        msg, code, http_status = _safe_aws_error(exc)
        raise AWSMonitorError(msg, code=code, status_code=http_status) from exc

    actual_account = str(identity.get("Account", "")).strip()
    if actual_account and actual_account != account.account_id:
        raise AWSMonitorError(
            f"STS identity account '{actual_account}' does not match registered account '{account.account_id}'.",
            code="ACCOUNT_ID_MISMATCH",
            status_code=403,
        )
    return temp_session, identity


def verify_aws_account(
    db: Session,
    account: AWSAccount,
    *,
    sts_client_factory: Optional[Callable[..., Any]] = None,
    session_factory: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Verify live STS AssumeRole + GetCallerIdentity for an AWSAccount."""
    try:
        _, identity = assume_read_only_session(
            account,
            sts_client_factory=sts_client_factory,
            session_factory=session_factory,
        )
    except AWSMonitorError as exc:
        account.connection_status = "ERROR"
        account.last_scan_error = exc.message
        db.commit()
        raise

    account.connection_status = "VERIFIED"
    account.verified_arn = identity.get("Arn")
    account.last_scan_error = None
    account.is_simulated = False
    db.commit()
    db.refresh(account)
    return {
        "verified": True,
        "account_id": identity.get("Account"),
        "arn": identity.get("Arn"),
        "user_id": identity.get("UserId"),
        "connection_status": account.connection_status,
    }


def _discover_regions(temp_session: Any, primary_region: str) -> List[str]:
    regions = [primary_region]
    try:
        ec2 = temp_session.client("ec2", region_name=primary_region, config=_BOTO_CONFIG)
        resp = ec2.describe_regions(AllRegions=False)
        for reg in resp.get("Regions", []):
            name = reg.get("RegionName")
            if name and name not in regions:
                regions.append(name)
    except Exception:
        # Fallback cleanly to primary region if ec2:DescribeRegions is restricted
        pass
    return regions[:5]


def _map_guardduty_severity(score: float) -> str:
    if score >= 7.0:
        return "Critical" if score >= 8.5 else "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def _scan_guardduty(
    temp_session: Any, regions: List[str], account: AWSAccount
) -> Tuple[Dict[str, Any], List[AWSFinding]]:
    findings: List[AWSFinding] = []
    detectors_found = 0
    errors: List[str] = []
    access_denied = False

    for reg in regions:
        try:
            gd = temp_session.client("guardduty", region_name=reg, config=_BOTO_CONFIG)
            det_ids = gd.list_detectors().get("DetectorIds", [])
            if not det_ids:
                continue
            detectors_found += len(det_ids)
            for det_id in det_ids:
                f_ids = gd.list_findings(
                    DetectorId=det_id,
                    FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}},
                    MaxResults=50,
                ).get("FindingIds", [])
                if not f_ids:
                    continue
                details = gd.get_findings(DetectorId=det_id, FindingIds=f_ids).get("Findings", [])
                for item in details:
                    res = item.get("Resource", {})
                    res_id = (
                        res.get("InstanceDetails", {}).get("InstanceId")
                        or res.get("AccessKeyDetails", {}).get("UserName")
                        or item.get("Id")
                    )
                    findings.append(
                        AWSFinding(
                            organization_id=account.organization_id,
                            aws_account_id=account.id,
                            service="GuardDuty",
                            finding_type=item.get("Type", "GuardDuty/Finding"),
                            severity=_map_guardduty_severity(float(item.get("Severity", 4.0))),
                            resource_id=res_id,
                            description=item.get("Description") or item.get("Title") or "GuardDuty finding",
                            remediation_guidance="Inspect GuardDuty finding details and isolate affected workload if confirmed.",
                            raw_finding_json=json.dumps({"id": item.get("Id"), "region": reg, "live": True}),
                            is_simulated=False,
                            is_demo=account.is_demo,
                            created_at=datetime.utcnow(),
                        )
                    )
        except ClientError as exc:
            msg, code, _ = _safe_aws_error(exc)
            if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
                access_denied = True
            errors.append(f"{reg}: {msg}")
        except Exception as exc:
            msg, _, _ = _safe_aws_error(exc)
            errors.append(f"{reg}: {msg}")

    if access_denied and detectors_found == 0:
        status = {"status": "ACCESS_DENIED", "regions_checked": regions, "error": errors[0] if errors else None}
    elif errors and detectors_found == 0:
        status = {"status": "ERROR", "regions_checked": regions, "error": errors[0]}
    elif detectors_found == 0:
        status = {"status": "NOT_ENABLED", "regions_checked": regions, "detail": "No active GuardDuty detectors found."}
    else:
        status = {"status": "OK", "regions_checked": regions, "detectors": detectors_found, "findings": len(findings)}
    return status, findings


def _scan_securityhub(
    temp_session: Any, primary_region: str, account: AWSAccount
) -> Tuple[Dict[str, Any], List[AWSFinding]]:
    findings: List[AWSFinding] = []
    try:
        sh = temp_session.client("securityhub", region_name=primary_region, config=_BOTO_CONFIG)
        resp = sh.get_findings(
            Filters={"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]},
            MaxResults=50,
        )
        for item in resp.get("Findings", []):
            sev_label = (item.get("Severity", {}) or {}).get("Label", "MEDIUM").title()
            if sev_label == "Informational":
                sev_label = "Low"
            resources = item.get("Resources") or []
            res_id = resources[0].get("Id") if resources else item.get("Id")
            rem = ((item.get("Remediation") or {}).get("Recommendation") or {}).get("Text")
            findings.append(
                AWSFinding(
                    organization_id=account.organization_id,
                    aws_account_id=account.id,
                    service="SecurityHub",
                    finding_type=(item.get("Types") or ["SecurityHub/Finding"])[0][:100],
                    severity=sev_label if sev_label in ("Critical", "High", "Medium", "Low") else "Medium",
                    resource_id=res_id,
                    description=item.get("Description") or item.get("Title") or "Security Hub finding",
                    remediation_guidance=rem or "Follow AWS Security Hub standard remediation guidance.",
                    raw_finding_json=json.dumps({"id": item.get("Id"), "region": primary_region, "live": True}),
                    is_simulated=False,
                    is_demo=account.is_demo,
                    created_at=datetime.utcnow(),
                )
            )
        return {"status": "OK", "region": primary_region, "findings": len(findings)}, findings
    except ClientError as exc:
        msg, code, _ = _safe_aws_error(exc)
        if code == "InvalidAccessException" or "not subscribed" in msg.lower():
            return {"status": "NOT_ENABLED", "region": primary_region, "detail": "Security Hub is not enabled."}, []
        if code in ("AccessDenied", "AccessDeniedException"):
            return {"status": "ACCESS_DENIED", "region": primary_region, "error": msg}, []
        return {"status": "ERROR", "region": primary_region, "error": msg}, []
    except Exception as exc:
        msg, _, _ = _safe_aws_error(exc)
        return {"status": "ERROR", "region": primary_region, "error": msg}, []


def _scan_s3(
    temp_session: Any, account: AWSAccount
) -> Tuple[Dict[str, Any], List[AWSResource], List[AWSFinding]]:
    resources: List[AWSResource] = []
    findings: List[AWSFinding] = []
    now = datetime.utcnow()
    try:
        s3 = temp_session.client("s3", region_name=account.region, config=_BOTO_CONFIG)
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as exc:
        msg, code, _ = _safe_aws_error(exc)
        st = "ACCESS_DENIED" if code in ("AccessDenied", "AccessDeniedException") else "ERROR"
        return {"status": st, "error": msg}, resources, findings
    except Exception as exc:
        msg, _, _ = _safe_aws_error(exc)
        return {"status": "ERROR", "error": msg}, resources, findings

    for bucket in buckets[:100]:
        name = bucket.get("Name")
        if not name:
            continue
        pab_enabled = False
        encrypted = False
        public_acl = False

        try:
            pab = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            pab_enabled = all(
                bool(pab.get(k))
                for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "NoSuchPublicAccessBlockConfiguration":
                pab_enabled = False

        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            encrypted = len(rules) > 0
        except ClientError:
            encrypted = False

        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []):
                uri = (grant.get("Grantee") or {}).get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    public_acl = True
        except ClientError:
            pass

        compliant = pab_enabled and encrypted and not public_acl
        resources.append(
            AWSResource(
                organization_id=account.organization_id,
                aws_account_id=account.id,
                resource_type="S3_BUCKET",
                resource_id=f"arn:aws:s3:::{name}",
                resource_name=name,
                arn=f"arn:aws:s3:::{name}",
                region=account.region,
                configuration_json=json.dumps({
                    "public_access_block_complete": pab_enabled,
                    "default_encryption": encrypted,
                    "public_acl": public_acl,
                    "live": True,
                }),
                compliance_status="Compliant" if compliant else "Non-Compliant",
                is_simulated=False,
                is_demo=account.is_demo,
                last_scanned_at=now,
            )
        )
        if not pab_enabled or public_acl:
            findings.append(
                AWSFinding(
                    organization_id=account.organization_id,
                    aws_account_id=account.id,
                    service="S3",
                    finding_type="S3Bucket/PublicAccessBlockDisabled",
                    severity="High" if public_acl else "Medium",
                    resource_id=f"arn:aws:s3:::{name}",
                    description=f"S3 bucket '{name}' does not have full S3 Block Public Access enabled"
                    + (" and has a public ACL grant." if public_acl else "."),
                    remediation_guidance="Enable all 4 S3 Block Public Access settings on the bucket and remove public ACLs.",
                    raw_finding_json=json.dumps({"bucket": name, "pab": pab_enabled, "public_acl": public_acl, "live": True}),
                    is_simulated=False,
                    is_demo=account.is_demo,
                    created_at=now,
                )
            )
        if not encrypted:
            findings.append(
                AWSFinding(
                    organization_id=account.organization_id,
                    aws_account_id=account.id,
                    service="S3",
                    finding_type="S3Bucket/DefaultEncryptionMissing",
                    severity="Medium",
                    resource_id=f"arn:aws:s3:::{name}",
                    description=f"S3 bucket '{name}' has no explicit default server-side encryption configuration.",
                    remediation_guidance="Configure default SSE-S3 or SSE-KMS encryption on the S3 bucket.",
                    raw_finding_json=json.dumps({"bucket": name, "encrypted": False, "live": True}),
                    is_simulated=False,
                    is_demo=account.is_demo,
                    created_at=now,
                )
            )

    return {"status": "OK", "buckets_scanned": len(resources), "findings": len(findings)}, resources, findings


def _scan_iam(
    temp_session: Any, account: AWSAccount
) -> Tuple[Dict[str, Any], List[AWSResource], List[AWSFinding]]:
    resources: List[AWSResource] = []
    findings: List[AWSFinding] = []
    now = datetime.utcnow()
    try:
        iam = temp_session.client("iam", region_name=account.region, config=_BOTO_CONFIG)
        summary = iam.get_account_summary().get("SummaryMap", {})
    except ClientError as exc:
        msg, code, _ = _safe_aws_error(exc)
        st = "ACCESS_DENIED" if code in ("AccessDenied", "AccessDeniedException") else "ERROR"
        return {"status": st, "error": msg}, resources, findings
    except Exception as exc:
        msg, _, _ = _safe_aws_error(exc)
        return {"status": "ERROR", "error": msg}, resources, findings

    root_mfa = bool(summary.get("AccountMFAEnabled", 0))
    root_keys = int(summary.get("AccountAccessKeysPresent", 0))
    resources.append(
        AWSResource(
            organization_id=account.organization_id,
            aws_account_id=account.id,
            resource_type="IAM_ACCOUNT",
            resource_id=f"arn:aws:iam::{account.account_id}:root",
            resource_name=f"iam-account-{account.account_id}",
            arn=f"arn:aws:iam::{account.account_id}:root",
            region="global",
            configuration_json=json.dumps({"root_mfa_enabled": root_mfa, "root_access_keys": root_keys, "live": True}),
            compliance_status="Compliant" if (root_mfa and root_keys == 0) else "Non-Compliant",
            is_simulated=False,
            is_demo=account.is_demo,
            last_scanned_at=now,
        )
    )
    if not root_mfa:
        findings.append(
            AWSFinding(
                organization_id=account.organization_id,
                aws_account_id=account.id,
                service="IAM",
                finding_type="IAM/RootAccountWithoutMFA",
                severity="Critical",
                resource_id=f"arn:aws:iam::{account.account_id}:root",
                description="AWS root account does not have MFA enabled.",
                remediation_guidance="Enable hardware or virtual MFA on the AWS root account immediately.",
                raw_finding_json=json.dumps({"root_mfa_enabled": False, "live": True}),
                is_simulated=False,
                is_demo=account.is_demo,
                created_at=now,
            )
        )
    if root_keys > 0:
        findings.append(
            AWSFinding(
                organization_id=account.organization_id,
                aws_account_id=account.id,
                service="IAM",
                finding_type="IAM/RootAccountAccessKeysPresent",
                severity="Critical",
                resource_id=f"arn:aws:iam::{account.account_id}:root",
                description="AWS root account has active access keys.",
                remediation_guidance="Delete root account access keys and use least-privilege IAM roles instead.",
                raw_finding_json=json.dumps({"root_access_keys": root_keys, "live": True}),
                is_simulated=False,
                is_demo=account.is_demo,
                created_at=now,
            )
        )

    try:
        iam.get_account_password_policy()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
            findings.append(
                AWSFinding(
                    organization_id=account.organization_id,
                    aws_account_id=account.id,
                    service="IAM",
                    finding_type="IAM/PasswordPolicyNotConfigured",
                    severity="Medium",
                    resource_id=f"arn:aws:iam::{account.account_id}:account-password-policy",
                    description="No custom IAM account password policy is configured.",
                    remediation_guidance="Configure a strong IAM password policy requiring >=14 characters and complexity.",
                    raw_finding_json=json.dumps({"password_policy": False, "live": True}),
                    is_simulated=False,
                    is_demo=account.is_demo,
                    created_at=now,
                )
            )

    users_checked = 0
    try:
        users = iam.list_users(MaxItems=50).get("Users", [])
        for usr in users:
            uname = usr.get("UserName")
            if not uname:
                continue
            users_checked += 1
            mfa_devices = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            has_mfa = len(mfa_devices) > 0
            if not has_mfa:
                findings.append(
                    AWSFinding(
                        organization_id=account.organization_id,
                        aws_account_id=account.id,
                        service="IAM",
                        finding_type="IAMUser/MFANotEnabled",
                        severity="High",
                        resource_id=usr.get("Arn") or uname,
                        description=f"IAM user '{uname}' has no MFA device configured.",
                        remediation_guidance="Require MFA for all IAM users or migrate human access to SSO/IAM Identity Center.",
                        raw_finding_json=json.dumps({"user": uname, "mfa": False, "live": True}),
                        is_simulated=False,
                        is_demo=account.is_demo,
                        created_at=now,
                    )
                )
    except ClientError:
        pass

    return {"status": "OK", "users_checked": users_checked, "findings": len(findings)}, resources, findings


def scan_aws_account(
    db: Session,
    account: AWSAccount,
    *,
    sts_client_factory: Optional[Callable[..., Any]] = None,
    session_factory: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Execute a full read-only AWS posture scan and persist live findings/resources."""
    try:
        temp_session, identity = assume_read_only_session(
            account,
            sts_client_factory=sts_client_factory,
            session_factory=session_factory,
        )
    except AWSMonitorError as exc:
        account.connection_status = "ERROR"
        account.last_scan_status = "FAILED"
        account.last_scan_error = exc.message
        db.commit()
        raise

    account.connection_status = "VERIFIED"
    account.verified_arn = identity.get("Arn")
    account.is_simulated = False

    regions = _discover_regions(temp_session, account.region)
    gd_status, gd_findings = _scan_guardduty(temp_session, regions, account)
    sh_status, sh_findings = _scan_securityhub(temp_session, account.region, account)
    s3_status, s3_resources, s3_findings = _scan_s3(temp_session, account)
    iam_status, iam_resources, iam_findings = _scan_iam(temp_session, account)

    service_statuses = {
        "sts": {"status": "OK", "arn": identity.get("Arn"), "account_id": identity.get("Account")},
        "guardduty": gd_status,
        "securityhub": sh_status,
        "s3": s3_status,
        "iam": iam_status,
        "regions_discovered": regions,
    }

    checks = [gd_status["status"], sh_status["status"], s3_status["status"], iam_status["status"]]
    failed_checks = sum(1 for c in checks if c in ("ERROR", "ACCESS_DENIED"))
    if failed_checks == len(checks):
        overall_status = "FAILED"
    elif failed_checks > 0:
        overall_status = "PARTIAL"
    else:
        overall_status = "SUCCESS"

    now = datetime.utcnow()
    # Replace prior live (non-simulated) findings/resources for this account so scans stay fresh
    db.query(AWSFinding).filter(
        AWSFinding.organization_id == account.organization_id,
        AWSFinding.aws_account_id == account.id,
        AWSFinding.is_simulated == False,
    ).delete(synchronize_session=False)
    db.query(AWSResource).filter(
        AWSResource.organization_id == account.organization_id,
        AWSResource.aws_account_id == account.id,
        AWSResource.is_simulated == False,
    ).delete(synchronize_session=False)

    all_findings = gd_findings + sh_findings + s3_findings + iam_findings
    all_resources = s3_resources + iam_resources
    for item in all_findings:
        db.add(item)
    for res in all_resources:
        db.add(res)

    account.last_scan_status = overall_status
    account.service_status_json = json.dumps(service_statuses)
    if overall_status in ("SUCCESS", "PARTIAL"):
        account.last_synced = now
        account.last_successful_scan_at = now
        account.last_scan_error = None if overall_status == "SUCCESS" else "One or more AWS services returned partial errors."
    else:
        account.last_scan_error = "All AWS service checks failed or were denied."

    db.commit()
    db.refresh(account)

    if overall_status == "FAILED":
        raise AWSMonitorError(
            "All AWS service checks failed or were access-denied. Check IAM read-only permissions.",
            code="SCAN_FAILED",
            status_code=502,
        )

    return {
        "status": overall_status,
        "account_id": account.account_id,
        "verified_arn": account.verified_arn,
        "last_successful_scan_at": account.last_successful_scan_at,
        "live_findings_count": len(all_findings),
        "resources_scanned": len(all_resources),
        "service_statuses": service_statuses,
        "is_simulated": False,
    }
