"""Phase 5 Milestone 5.2: M07 DetectionRule MITRE/Sigma & DetectionResult deduplication

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-11-29 12:25:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, Sequence[str], None] = "b2c3d4e5f6a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("detection_rules", schema=None) as batch_op:
        batch_op.add_column(sa.Column("mitre_tactic", sa.String(length=100), nullable=True))
        batch_op.add_column(sa.Column("mitre_technique_id", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("mitre_technique_name", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("rule_version", sa.Integer(), nullable=False, server_default="1"))
        batch_op.add_column(sa.Column("rule_source", sa.String(length=32), nullable=False, server_default="native"))
        batch_op.add_column(sa.Column("sigma_yaml", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch_op.create_index("ix_detection_rules_mitre_tactic", ["mitre_tactic"], unique=False)
        batch_op.create_index("ix_detection_rules_mitre_technique_id", ["mitre_technique_id"], unique=False)
        batch_op.create_index("ix_detection_rules_is_demo", ["is_demo"], unique=False)

    with op.batch_alter_table("detection_results", schema=None) as batch_op:
        batch_op.add_column(sa.Column("dedup_key", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("hit_count", sa.Integer(), nullable=False, server_default="1"))
        batch_op.add_column(sa.Column("first_seen", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("last_seen", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("acknowledged_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("resolved_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("rule_version", sa.Integer(), nullable=False, server_default="1"))
        batch_op.create_index("ix_detection_results_status", ["status"], unique=False)
        batch_op.create_index("ix_detection_results_dedup_key", ["dedup_key"], unique=False)
        batch_op.create_index("ix_detection_results_assigned_to_user_id", ["assigned_to_user_id"], unique=False)
        batch_op.create_index("idx_det_org_demo_dedup_status", ["organization_id", "is_demo", "dedup_key", "status"], unique=False)

    with op.batch_alter_table("correlated_event_groups", schema=None) as batch_op:
        batch_op.add_column(sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch_op.create_index("ix_correlated_event_groups_is_demo", ["is_demo"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("correlated_event_groups", schema=None) as batch_op:
        batch_op.drop_index("ix_correlated_event_groups_is_demo")
        batch_op.drop_column("is_demo")

    with op.batch_alter_table("detection_results", schema=None) as batch_op:
        batch_op.drop_index("idx_det_org_demo_dedup_status")
        batch_op.drop_index("ix_detection_results_assigned_to_user_id")
        batch_op.drop_index("ix_detection_results_dedup_key")
        batch_op.drop_index("ix_detection_results_status")
        batch_op.drop_column("rule_version")
        batch_op.drop_column("resolved_at")
        batch_op.drop_column("acknowledged_at")
        batch_op.drop_column("assigned_to_user_id")
        batch_op.drop_column("last_seen")
        batch_op.drop_column("first_seen")
        batch_op.drop_column("hit_count")
        batch_op.drop_column("dedup_key")

    with op.batch_alter_table("detection_rules", schema=None) as batch_op:
        batch_op.drop_index("ix_detection_rules_is_demo")
        batch_op.drop_index("ix_detection_rules_mitre_technique_id")
        batch_op.drop_index("ix_detection_rules_mitre_tactic")
        batch_op.drop_column("is_demo")
        batch_op.drop_column("sigma_yaml")
        batch_op.drop_column("rule_source")
        batch_op.drop_column("rule_version")
        batch_op.drop_column("mitre_technique_name")
        batch_op.drop_column("mitre_technique_id")
        batch_op.drop_column("mitre_tactic")
