"""phase2 sensor and host posture

Revision ID: c8e3f9a1b204
Revises: c2a7d9e4f112
Create Date: 2026-11-26 14:55:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c8e3f9a1b204"
down_revision: Union[str, Sequence[str], None] = "c2a7d9e4f112"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, table_name: str) -> bool:
    return table_name in inspector.get_table_names()


def _get_columns(inspector, table_name: str) -> set[str]:
    if not _has_table(inspector, table_name):
        return set()
    return {col["name"] for col in inspector.get_columns(table_name)}


def _add_col_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if column.name not in _get_columns(inspector, table_name):
        op.add_column(table_name, column)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # 1. Remove duplicate pending_commands queue from sensors and add M01 governance columns
    if "pending_commands" in _get_columns(inspector, "sensors"):
        op.drop_column("sensors", "pending_commands")

    _add_col_if_missing(inspector, "sensors", sa.Column("permissions_json", sa.Text(), nullable=True))
    _add_col_if_missing(inspector, "sensors", sa.Column("scan_scope_json", sa.Text(), nullable=True))
    _add_col_if_missing(inspector, "sensors", sa.Column("desired_version", sa.String(length=50), nullable=True))
    _add_col_if_missing(inspector, "sensors", sa.Column("revoked_at", sa.DateTime(), nullable=True))
    _add_col_if_missing(inspector, "sensors", sa.Column("revoked_by_user_id", sa.String(length=36), nullable=True))

    # 2. Host posture snapshots table
    if not _has_table(inspector, "host_posture_snapshots"):
        op.create_table(
            "host_posture_snapshots",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sensor_id", sa.String(length=36), sa.ForeignKey("sensors.id", ondelete="CASCADE"), nullable=False),
            sa.Column("asset_id", sa.String(length=36), sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
            sa.Column("os_platform", sa.String(length=50), nullable=False, server_default="Windows"),
            sa.Column("os_version", sa.String(length=128), nullable=True),
            sa.Column("is_elevated", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("defender_status_json", sa.Text(), nullable=True),
            sa.Column("firewall_profiles_json", sa.Text(), nullable=True),
            sa.Column("bitlocker_status_json", sa.Text(), nullable=True),
            sa.Column("windows_update_json", sa.Text(), nullable=True),
            sa.Column("local_admins_json", sa.Text(), nullable=True),
            sa.Column("rdp_status_json", sa.Text(), nullable=True),
            sa.Column("smb1_status_json", sa.Text(), nullable=True),
            sa.Column("listening_ports_json", sa.Text(), nullable=True),
            sa.Column("installed_software_json", sa.Text(), nullable=True),
            sa.Column("capabilities_json", sa.Text(), nullable=True),
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("collected_at", sa.DateTime(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_host_posture_snapshots_organization_id", "host_posture_snapshots", ["organization_id"], unique=False)
        op.create_index("ix_host_posture_snapshots_sensor_id", "host_posture_snapshots", ["sensor_id"], unique=False)
        op.create_index("ix_host_posture_snapshots_asset_id", "host_posture_snapshots", ["asset_id"], unique=False)
        op.create_index("ix_host_posture_snapshots_collected_at", "host_posture_snapshots", ["collected_at"], unique=False)
        op.create_index("ix_host_posture_snapshots_is_demo", "host_posture_snapshots", ["is_demo"], unique=False)

    # 3. Shared normalized findings table
    if not _has_table(inspector, "findings"):
        op.create_table(
            "findings",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sensor_id", sa.String(length=36), sa.ForeignKey("sensors.id", ondelete="CASCADE"), nullable=True),
            sa.Column("asset_id", sa.String(length=36), sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
            sa.Column("category", sa.String(length=50), nullable=False, server_default="host_posture"),
            sa.Column("source_check", sa.String(length=100), nullable=False),
            sa.Column("finding_fingerprint", sa.String(length=128), nullable=False),
            sa.Column("title", sa.String(length=255), nullable=False),
            sa.Column("severity", sa.String(length=32), nullable=False, server_default="Informational"),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="open"),
            sa.Column("evidence", sa.Text(), nullable=False),
            sa.Column("recommendation", sa.Text(), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("first_seen_at", sa.DateTime(), nullable=False),
            sa.Column("detected_at", sa.DateTime(), nullable=False),
            sa.Column("resolved_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_findings_organization_id", "findings", ["organization_id"], unique=False)
        op.create_index("ix_findings_sensor_id", "findings", ["sensor_id"], unique=False)
        op.create_index("ix_findings_asset_id", "findings", ["asset_id"], unique=False)
        op.create_index("ix_findings_category", "findings", ["category"], unique=False)
        op.create_index("ix_findings_source_check", "findings", ["source_check"], unique=False)
        op.create_index("ix_findings_finding_fingerprint", "findings", ["finding_fingerprint"], unique=False)
        op.create_index("ix_findings_severity", "findings", ["severity"], unique=False)
        op.create_index("ix_findings_status", "findings", ["status"], unique=False)
        op.create_index("ix_findings_detected_at", "findings", ["detected_at"], unique=False)
        op.create_index("ix_findings_is_demo", "findings", ["is_demo"], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    for tbl in ("findings", "host_posture_snapshots"):
        if _has_table(inspector, tbl):
            op.drop_table(tbl)

    sensor_cols = _get_columns(inspector, "sensors")
    for col in ("revoked_by_user_id", "revoked_at", "desired_version", "scan_scope_json", "permissions_json"):
        if col in sensor_cols:
            op.drop_column("sensors", col)
    _add_col_if_missing(inspector, "sensors", sa.Column("pending_commands", sa.Text(), nullable=True))
