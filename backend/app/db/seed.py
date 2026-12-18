"""Database startup seeding without schema DDL or fabricated telemetry."""
from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy import inspect

from backend.app.config import settings
from backend.app.core.detection_engine import seed_default_detection_rules
from backend.app.core.security import hash_password
from backend.app.database import SessionLocal, engine, get_migration_session_factory
from backend.app.models.auth import Organization, OrganizationMembership, User
from backend.app.models.response import ResponsePlaybook

logger = logging.getLogger("sentinel.seed")


def _ensure_org_playbooks(db, org_id: str, now: datetime) -> None:
    defaults = [
        (
            "Isolate Host from Network",
            "Requests endpoint containment by restricting local network traffic except Sentinel management communication.",
            "isolate_endpoint",
            True,
        ),
        (
            "Revoke Compromised Sensor Credential",
            "Revokes active sensor API key and terminates ingestion privileges.",
            "revoke_sensor_credential",
            True,
        ),
    ]
    for name, desc, action_type, requires_approval in defaults:
        existing = (
            db.query(ResponsePlaybook)
            .filter(
                ResponsePlaybook.organization_id == org_id,
                ResponsePlaybook.action_type == action_type,
            )
            .first()
        )
        if not existing:
            db.add(
                ResponsePlaybook(
                    organization_id=org_id,
                    name=name,
                    description=desc,
                    action_type=action_type,
                    requires_approval=requires_approval,
                    is_enabled=True,
                    created_at=now,
                )
            )


def seed_database() -> None:
    """
    Initialize baseline admin/org structure if migrated; never creates schema or demo fixtures.
    Uses MIGRATION_DATABASE_URL (sentinel_migrator) when configured; never falls back to runtime
    when RLS_ENFORCEMENT_ENABLED=True on PostgreSQL.
    """
    mig_engine = None
    if settings.MIGRATION_DATABASE_URL and settings.MIGRATION_DATABASE_URL.strip():
        mig_engine, MigSession = get_migration_session_factory()
        target_engine = mig_engine
        session_factory = MigSession
    else:
        if settings.RLS_ENFORCEMENT_ENABLED:
            raise RuntimeError(
                "MIGRATION_DATABASE_URL is required for seed_database() when RLS_ENFORCEMENT_ENABLED=True."
            )
        target_engine = engine
        session_factory = SessionLocal

    try:
        if not inspect(target_engine).has_table("users"):
            logger.warning("Skipping seed_database: database schema not migrated yet. Run 'alembic upgrade head'.")
            return

        db = session_factory()
        from backend.app.core.rls_context import clear_rls_context, set_bootstrap_context
        set_bootstrap_context(db)
        try:
            admin_email = settings.INITIAL_ADMIN_EMAIL.lower().strip()
            admin_password = settings.INITIAL_ADMIN_PASSWORD
            now = datetime.utcnow()

            primary_org = db.query(Organization).filter(Organization.slug == "global-defense-soc").first()
            existing_user = db.query(User).filter(User.email == admin_email).first()

            if not existing_user and not admin_password:
                logger.info(
                    "INITIAL_ADMIN_PASSWORD is not configured; skipping initial admin bootstrap user creation."
                )
                if primary_org:
                    seed_default_detection_rules(db, primary_org.id)
                    _ensure_org_playbooks(db, primary_org.id, now)
                    db.commit()
                if settings.PUBLIC_DEMO_ENABLED:
                    from backend.app.db.public_demo import seed_public_demo_dataset
                    seed_public_demo_dataset(db)
                return

            if not existing_user and admin_password:
                existing_user = User(
                    email=admin_email,
                    hashed_password=hash_password(admin_password),
                    full_name="Chief Information Security Officer",
                    is_active=True,
                    is_platform_admin=True,
                    must_change_password=True,
                    account_type="organization",
                )
                db.add(existing_user)
                db.flush()

            if not primary_org:
                primary_org = Organization(
                    name="Global Defense SOC",
                    slug="global-defense-soc",
                    is_active=True,
                    account_type="organization",
                    demo_mode_enabled=False,
                )
                db.add(primary_org)
                db.flush()

            if existing_user:
                membership = (
                    db.query(OrganizationMembership)
                    .filter(
                        OrganizationMembership.user_id == existing_user.id,
                        OrganizationMembership.organization_id == primary_org.id,
                    )
                    .first()
                )
                if not membership:
                    db.add(
                        OrganizationMembership(
                            user_id=existing_user.id,
                            organization_id=primary_org.id,
                            role="Owner",
                        )
                    )

            seed_default_detection_rules(db, primary_org.id)
            _ensure_org_playbooks(db, primary_org.id, now)
            db.commit()
            if settings.PUBLIC_DEMO_ENABLED:
                from backend.app.db.public_demo import seed_public_demo_dataset
                seed_public_demo_dataset(db)
        finally:
            clear_rls_context(db)
            db.close()
    finally:
        if mig_engine is not None:
            mig_engine.dispose()


if __name__ == "__main__":
    seed_database()
