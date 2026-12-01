"""Safe, explicitly gated local dev recovery tool for unreadable MFA or Vault secrets."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.app.config import is_development_environment, settings
from backend.app.core.audit import record_audit_log
from backend.app.core.crypto import SecretDecryptionError, decrypt_secret
from backend.app.core.mfa_service import clear_pending_mfa
from backend.app.database import SessionLocal
from backend.app.models.auth import EncryptedSecret, User


def inspect_or_recover(db, *, apply_reset: bool = False, include_vault: bool = False) -> dict:
    """Inspect decryptability (dry-run default); reset unreadable dev rows ONLY when explicitly confirmed."""
    unreadable_mfa = []
    readable_mfa = 0
    for user in db.query(User).filter(User.mfa_secret.isnot(None)).all():
        try:
            decrypt_secret(user.mfa_secret)
            readable_mfa += 1
        except (SecretDecryptionError, RuntimeError):
            unreadable_mfa.append({"user_id": user.id, "email": user.email})
            if apply_reset:
                user.mfa_enabled = False
                user.mfa_secret = None
                clear_pending_mfa(user)
                user.mfa_last_used_step = None
                user.mfa_backup_codes_hash = None
                user.updated_at = datetime.utcnow()
                record_audit_log(
                    db,
                    action="DEV_MFA_SECRET_RESET",
                    user_id=user.id,
                    user_email=user.email,
                    target_type="User",
                    target_id=user.id,
                    details="Explicitly approved dev reset cleared unreadable MFA secret; no other tables modified.",
                )

    unreadable_vault = []
    readable_vault = 0
    for rec in db.query(EncryptedSecret).all():
        try:
            decrypt_secret(rec.encrypted_value)
            readable_vault += 1
        except (SecretDecryptionError, RuntimeError):
            unreadable_vault.append({"secret_id": rec.id, "name": rec.name, "provider": rec.provider, "key_hint": rec.key_hint})
            if apply_reset and include_vault:
                sid = rec.id
                sname = rec.name
                org_id = rec.organization_id
                db.delete(rec)
                record_audit_log(
                    db,
                    action="DEV_VAULT_SECRET_RESET",
                    organization_id=org_id,
                    target_type="EncryptedSecret",
                    target_id=sid,
                    details=f"Explicitly approved dev reset deleted unreadable vault secret '{sname}' for re-entry.",
                )

    if apply_reset:
        db.commit()

    return {
        "mode": "apply" if apply_reset else "dry_run",
        "mfa_readable": readable_mfa,
        "mfa_unreadable": unreadable_mfa,
        "vault_readable": readable_vault,
        "vault_unreadable": unreadable_vault,
        "vault_cleared": bool(apply_reset and include_vault),
    }


def main():
    parser = argparse.ArgumentParser(description="Inspect or reset unreadable MFA/Vault secrets in local dev DB")
    parser.add_argument("--apply", action="store_true", help="Actually clear unreadable dev records (requires --confirm-dev-reset)")
    parser.add_argument("--confirm-dev-reset", action="store_true", help="Explicit confirmation flag required with --apply")
    parser.add_argument("--include-vault", action="store_true", help="Also delete unreadable vault secrets so they can be re-entered")
    args = parser.parse_args()

    if not is_development_environment(settings.ENVIRONMENT):
        print("REFUSED: dev_recover_unreadable_secrets.py runs ONLY in development environments.", file=sys.stderr)
        sys.exit(2)

    if args.apply and not args.confirm_dev_reset:
        print("REFUSED: --apply requires explicit --confirm-dev-reset confirmation.", file=sys.stderr)
        sys.exit(2)

    import json
    with SessionLocal() as db:
        result = inspect_or_recover(db, apply_reset=bool(args.apply and args.confirm_dev_reset), include_vault=args.include_vault)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
