"""phase1 platform foundation

Revision ID: b1f4c8e2a901
Revises: 6b9ee0d25d10
Create Date: 2026-11-26 12:50:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "b1f4c8e2a901"
down_revision: Union[str, Sequence[str], None] = "6b9ee0d25d10"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, table_name: str) -> bool:
    return table_name in inspector.get_table_names()


def _get_columns(inspector, table_name: str) -> set[str]:
    if not _has_table(inspector, table_name):
        return set()
    return {col["name"] for col in inspector.get_columns(table_name)}


def _get_indexes(inspector, table_name: str) -> dict[str, dict]:
    if not _has_table(inspector, table_name):
        return {}
    return {idx["name"]: idx for idx in inspector.get_indexes(table_name)}


def _add_col_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if column.name not in _get_columns(inspector, table_name):
        op.add_column(table_name, column)


def _add_is_demo_column(inspector, table_name: str) -> None:
    cols = _get_columns(inspector, table_name)
    if "is_demo" not in cols:
        op.add_column(
            table_name,
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        )
    idx_name = f"ix_{table_name}_is_demo"
    if idx_name not in _get_indexes(inspector, table_name):
        op.create_index(idx_name, table_name, ["is_demo"], unique=False)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # 1. Users hardening & MFA fields
    user_cols = _get_columns(inspector, "users")
    if "must_change_password" not in user_cols:
        op.add_column(
            "users",
            sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.false()),
        )
    else:
        null_count = bind.execute(
            sa.text("SELECT COUNT(*) FROM users WHERE must_change_password IS NULL")
        ).scalar_one()
        if null_count and int(null_count) > 0:
            raise RuntimeError(
                f"Cannot enforce NOT NULL on users.must_change_password: found {null_count} NULL row(s)."
            )
        with op.batch_alter_table("users", schema=None) as batch_op:
            batch_op.alter_column(
                "must_change_password",
                existing_type=sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
    _add_col_if_missing(inspector, "users", sa.Column("account_type", sa.String(length=32), nullable=False, server_default="organization"))
    _add_col_if_missing(inspector, "users", sa.Column("mfa_pending_secret", sa.Text(), nullable=True))
    _add_col_if_missing(inspector, "users", sa.Column("mfa_backup_codes_hash", sa.Text(), nullable=True))

    # 2. Organizations Demo Mode, account_type & retention settings
    _add_col_if_missing(inspector, "organizations", sa.Column("account_type", sa.String(length=32), nullable=False, server_default="organization"))
    _add_col_if_missing(inspector, "organizations", sa.Column("demo_mode_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_col_if_missing(inspector, "organizations", sa.Column("retention_days_events", sa.Integer(), nullable=False, server_default="90"))
    _add_col_if_missing(inspector, "organizations", sa.Column("retention_days_audit", sa.Integer(), nullable=False, server_default="365"))
    _add_col_if_missing(inspector, "organizations", sa.Column("retention_days_notifications", sa.Integer(), nullable=False, server_default="90"))

    # 3. UserSession revocation support
    _add_col_if_missing(inspector, "user_sessions", sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_col_if_missing(inspector, "user_sessions", sa.Column("revoked_at", sa.DateTime(), nullable=True))

    # 4. Pre-existing columns previously managed via ad-hoc ALTER TABLE
    _add_col_if_missing(inspector, "incidents", sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_col_if_missing(inspector, "assets", sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"))
    _add_col_if_missing(inspector, "sensors", sa.Column("pending_commands", sa.Text(), nullable=True))

    # 5. ThreatIndicator tenant column + is_demo isolation column across domain models
    _add_col_if_missing(inspector, "threat_indicators", sa.Column("organization_id", sa.String(length=36), nullable=True))
    if "ix_threat_indicators_organization_id" not in _get_indexes(inspector, "threat_indicators"):
        op.create_index("ix_threat_indicators_organization_id", "threat_indicators", ["organization_id"], unique=False)

    for tbl in (
        "assets",
        "sensors",
        "networks",
        "network_devices",
        "network_topology_links",
        "ip_observations",
        "ip_investigations",
        "security_events",
        "threat_indicators",
        "detection_results",
        "incidents",
        "aws_findings",
    ):
        _add_is_demo_column(inspector, tbl)

    # 6. Scope DetectionRule rule_code uniqueness per organization
    dr_indexes = _get_indexes(inspector, "detection_rules")
    old_rule_idx = dr_indexes.get("ix_detection_rules_rule_code")
    if old_rule_idx and old_rule_idx.get("unique"):
        op.drop_index("ix_detection_rules_rule_code", table_name="detection_rules")
        op.create_index("ix_detection_rules_rule_code", "detection_rules", ["rule_code"], unique=False)
    if "uq_detection_rule_org_code" not in dr_indexes:
        op.create_index(
            "uq_detection_rule_org_code",
            "detection_rules",
            ["organization_id", "rule_code"],
            unique=True,
        )

    # 7. New Phase 1 security tables
    if not _has_table(inspector, "organization_invites"):
        op.create_table(
            "organization_invites",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("email", sa.String(length=255), nullable=False),
            sa.Column("role", sa.String(length=50), nullable=False, server_default="Viewer"),
            sa.Column("token_hash", sa.String(length=64), nullable=False),
            sa.Column("invited_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="pending"),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("accepted_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_organization_invites_organization_id", "organization_invites", ["organization_id"], unique=False)
        op.create_index("ix_organization_invites_email", "organization_invites", ["email"], unique=False)
        op.create_index("ix_organization_invites_token_hash", "organization_invites", ["token_hash"], unique=True)
        op.create_index("ix_organization_invites_status", "organization_invites", ["status"], unique=False)

    if not _has_table(inspector, "password_reset_tokens"):
        op.create_table(
            "password_reset_tokens",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("token_hash", sa.String(length=64), nullable=False),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("used_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_password_reset_tokens_user_id", "password_reset_tokens", ["user_id"], unique=False)
        op.create_index("ix_password_reset_tokens_token_hash", "password_reset_tokens", ["token_hash"], unique=True)

    if not _has_table(inspector, "login_attempts"):
        op.create_table(
            "login_attempts",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("email", sa.String(length=255), nullable=False),
            sa.Column("ip_address", sa.String(length=45), nullable=True),
            sa.Column("succeeded", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("reason", sa.String(length=120), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_login_attempts_email", "login_attempts", ["email"], unique=False)
        op.create_index("ix_login_attempts_ip_address", "login_attempts", ["ip_address"], unique=False)
        op.create_index("ix_login_attempts_created_at", "login_attempts", ["created_at"], unique=False)

    if not _has_table(inspector, "encrypted_secrets"):
        op.create_table(
            "encrypted_secrets",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("provider", sa.String(length=64), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("encrypted_value", sa.Text(), nullable=False),
            sa.Column("key_hint", sa.String(length=32), nullable=False),
            sa.Column("created_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_encrypted_secrets_organization_id", "encrypted_secrets", ["organization_id"], unique=False)
        op.create_index("ix_encrypted_secrets_provider", "encrypted_secrets", ["provider"], unique=False)
        op.create_index("uq_encrypted_secret_org_name", "encrypted_secrets", ["organization_id", "name"], unique=True)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    for tbl in ("encrypted_secrets", "login_attempts", "password_reset_tokens", "organization_invites"):
        if _has_table(inspector, tbl):
            op.drop_table(tbl)

    dr_indexes = _get_indexes(inspector, "detection_rules")
    if "uq_detection_rule_org_code" in dr_indexes:
        op.drop_index("uq_detection_rule_org_code", table_name="detection_rules")

    for tbl in (
        "assets",
        "sensors",
        "networks",
        "network_devices",
        "network_topology_links",
        "ip_observations",
        "ip_investigations",
        "security_events",
        "threat_indicators",
        "detection_results",
        "incidents",
        "aws_findings",
    ):
        idx_name = f"ix_{tbl}_is_demo"
        if idx_name in _get_indexes(inspector, tbl):
            op.drop_index(idx_name, table_name=tbl)
        if "is_demo" in _get_columns(inspector, tbl):
            op.drop_column(tbl, "is_demo")
