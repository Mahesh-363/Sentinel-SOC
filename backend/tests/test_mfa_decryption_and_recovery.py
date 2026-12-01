"""Task 3 regression tests: persistent dev keys, MultiFernet rotation, fallback, safe decryption failures, and recovery."""
import base64
import hashlib
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from backend.app.config import Settings, settings
from backend.app.core.crypto import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    generate_totp_code,
    parse_ciphertext_envelope,
    rotate_secret_ciphertext,
)
from backend.app.core.dev_keys import load_or_create_dev_key_bundle
from backend.app.models.auth import AuditLog, EncryptedSecret, User
from backend.scripts.dev_recover_unreadable_secrets import inspect_or_recover


def _register_org(client: TestClient, email: str, org_name: str, pw: str = "StrongPass#2026!"):
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": pw, "full_name": "Recovery Tester", "organization_name": org_name},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    return data["user_id"], org_id, {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}


def test_dev_key_persistence_across_restarts_and_prod_fail_closed(tmp_path: Path, monkeypatch):
    """Dev key file persists SECRET_KEY & Fernet key across reloads; non-dev still fails closed."""
    dev_file = tmp_path / ".sentinel_dev_keys.json"
    monkeypatch.setenv("SENTINEL_DEV_KEY_FILE", str(dev_file))
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("SECRETS_ENCRYPTION_KEY", raising=False)

    s1 = Settings(_env_file=None, ENVIRONMENT="development")
    s2 = Settings(_env_file=None, ENVIRONMENT="development")
    assert s1.SECRET_KEY == s2.SECRET_KEY and len(s1.SECRET_KEY) >= 48
    assert dev_file.exists()

    b1 = load_or_create_dev_key_bundle(dev_file)
    b2 = load_or_create_dev_key_bundle(dev_file)
    assert b1["keys"] == b2["keys"] and b1["active_key_id"] == b2["active_key_id"]

    # Non-dev with missing ENCRYPTION_KEY fails closed on crypto resolution
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", None)
    try:
        encrypt_secret("topsecret")
        assert False, "Expected RuntimeError when ENCRYPTION_KEY missing outside dev"
    except RuntimeError as exc:
        assert "ENCRYPTION_KEY" in str(exc)


def test_multifernet_versioning_rotation_and_legacy_fallback(monkeypatch):
    """MultiFernet supports key-id versioning, rotation, PREVIOUS_ENCRYPTION_KEYS, and legacy SECRET_KEY fallback."""
    key_v1 = Fernet.generate_key().decode("ascii")
    key_v2 = Fernet.generate_key().decode("ascii")
    legacy_secret_key = "legacy-static-dev-secret-key-at-least-32-chars!"

    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(settings, "SECRET_KEY", legacy_secret_key)
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", key_v1)
    monkeypatch.setattr(settings, "ENCRYPTION_KEY_ID", "k1")
    monkeypatch.setattr(settings, "PREVIOUS_ENCRYPTION_KEYS", None)

    ct_v1 = encrypt_secret("totp-secret-alpha")
    kid, _ = parse_ciphertext_envelope(ct_v1)
    assert kid == "k1"
    assert decrypt_secret(ct_v1) == "totp-secret-alpha"

    # Legacy unprefixed Fernet token encrypted via old sentinel-dev-vault:{SECRET_KEY} derivation
    legacy_fernet_bytes = base64.urlsafe_b64encode(
        hashlib.sha256(f"sentinel-dev-vault:{legacy_secret_key}".encode("utf-8")).digest()
    )
    legacy_raw_ct = Fernet(legacy_fernet_bytes).encrypt(b"legacy-totp-secret").decode("utf-8")
    assert not legacy_raw_ct.startswith("v2:")

    # Rotate to key_v2 while keeping key_v1 in PREVIOUS_ENCRYPTION_KEYS
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", key_v2)
    monkeypatch.setattr(settings, "ENCRYPTION_KEY_ID", "k2")
    monkeypatch.setattr(settings, "PREVIOUS_ENCRYPTION_KEYS", f"k1={key_v1}")

    assert decrypt_secret(ct_v1) == "totp-secret-alpha"
    assert decrypt_secret(legacy_raw_ct) == "legacy-totp-secret"
    rotated = rotate_secret_ciphertext(ct_v1)
    new_kid, _ = parse_ciphertext_envelope(rotated)
    assert new_kid == "k2" and decrypt_secret(rotated) == "totp-secret-alpha"


def test_mfa_and_vault_decryption_failure_never_500_and_non_lockout_recovery(client: TestClient, db_session, monkeypatch):
    """Wrong key returns safe 401/503 + audit log (never 500); backup codes and admin reset allow recovery."""
    key_a = Fernet.generate_key().decode("ascii")
    key_b = Fernet.generate_key().decode("ascii")
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", key_a)
    monkeypatch.setattr(settings, "PREVIOUS_ENCRYPTION_KEYS", None)

    email = "mfa_keyfail@defense.org"
    pw = "StrongPass#2026!"
    uid, _, headers = _register_org(client, email, "KeyFail Org", pw)

    # Enroll MFA and create a vault secret under key_a
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers).json()
    totp_secret = setup["secret"]
    enable = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": generate_totp_code(totp_secret)}).json()
    backup_code = enable["backup_codes"][0]

    sec = client.post(
        "/api/v1/secrets",
        headers=headers,
        json={"provider": "abuseipdb", "name": "live_api", "secret_value": "abip_live_987654321"},
    ).json()
    assert client.post(f"/api/v1/secrets/{sec['id']}/verify", headers=headers).json()["decryptable"] is True

    # Simulate lost key (switch active key to unrelated key_b without PREVIOUS_ENCRYPTION_KEYS)
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", key_b)

    # Login still succeeds (password OK -> MFA challenge issued), verify-login must NOT 500
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert login_res.status_code == 200 and login_res.json()["mfa_required"] is True
    chal = login_res.json()["mfa_challenge_token"]

    fail_verify = client.post("/api/v1/auth/mfa/verify-login", json={"challenge_token": chal, "code": "123456"})
    assert fail_verify.status_code in (401, 503) and fail_verify.status_code != 500
    assert "InvalidToken" not in fail_verify.text and "Traceback" not in fail_verify.text

    # Vault verify must fail safely with 503 + audit log (never 500)
    sec_fail = client.post(f"/api/v1/secrets/{sec['id']}/verify", headers=headers)
    assert sec_fail.status_code == 503

    mfa_audit = db_session.query(AuditLog).filter(AuditLog.user_id == uid, AuditLog.action == "MFA_SECRET_DECRYPTION_FAILED").first()
    vault_audit = db_session.query(AuditLog).filter(AuditLog.target_id == sec["id"], AuditLog.action == "VAULT_SECRET_DECRYPTION_FAILED").first()
    assert mfa_audit is not None and vault_audit is not None

    # Non-lockout: one-time hashed backup code STILL works even when encrypted TOTP cannot decrypt!
    backup_ok = client.post("/api/v1/auth/mfa/verify-login", json={"challenge_token": chal, "code": backup_code})
    assert backup_ok.status_code == 200 and backup_ok.json()["access_token"]

    # Admin recovery reset clears MFA safely + logs audit + allows clean re-enrollment
    admin_uid, _, admin_headers = _register_org(client, "recovery_admin@defense.org", "Second Admin Org", pw)
    # Use user's own owner token (headers) or same-org admin -> same-org owner clears target MFA cleanly
    reset_res = client.post(
        f"/api/v1/admin/users/{uid}/reset-mfa",
        headers=headers,
        json={"confirm_email": email, "reason": "Encryption key lost in local dev restart"},
    )
    assert reset_res.status_code == 200 and reset_res.json()["mfa_enabled"] is False
    assert db_session.query(AuditLog).filter(AuditLog.action == "ADMIN_MFA_RECOVERY_RESET", AuditLog.target_id == uid).first() is not None

    # Active sessions were revoked by reset-mfa; user signs back in cleanly with password and zero MFA lockout
    assert client.post(f"/api/v1/secrets/{sec['id']}/verify", headers=headers).status_code == 401
    relogin = client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert relogin.status_code == 200 and relogin.json().get("mfa_required") is False
    recovered_headers = {"Authorization": f"Bearer {relogin.json()['access_token']}", "X-Organization-Id": relogin.json()["organizations"][0]["id"]}

    # Malformed or unavailable encryption configuration fails safely without HTTP 500
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", "not-a-valid-fernet-key")
    bad_cfg = client.post(f"/api/v1/secrets/{sec['id']}/verify", headers=recovered_headers)
    assert bad_cfg.status_code == 503

    # Restoring key_a makes existing vault credential decryptable again & rotation updates key_id cleanly
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", key_a)
    assert client.post(f"/api/v1/secrets/{sec['id']}/verify", headers=recovered_headers).json()["decryptable"] is True

    # Gated dev recovery script works read-only on dry_run and clears unreadable rows on explicit apply
    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", key_b)
    dry = inspect_or_recover(db_session, apply_reset=False)
    assert len(dry["vault_unreadable"]) == 1
    assert db_session.query(EncryptedSecret).filter(EncryptedSecret.id == sec["id"]).first() is not None

    applied = inspect_or_recover(db_session, apply_reset=True, include_vault=True)
    assert len(applied["vault_unreadable"]) == 1 and applied["vault_cleared"] is True
    assert db_session.query(EncryptedSecret).filter(EncryptedSecret.id == sec["id"]).first() is None
