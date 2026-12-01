"""Phase 6: M06 Threat Intelligence IOC normalization, scoring tiers, and feed runs

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-11-29 16:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f6a7b8c9d0e1"
down_revision: Union[str, Sequence[str], None] = "e5f6a7b8c9d0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("threat_indicators", schema=None) as batch_op:
        batch_op.add_column(sa.Column("dedup_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("reputation_tier", sa.String(length=32), nullable=False, server_default="UNCERTAIN"))
        batch_op.add_column(sa.Column("score_explanation", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("hit_count", sa.Integer(), nullable=False, server_default="1"))
        batch_op.create_index("ix_threat_indicators_dedup_hash", ["dedup_hash"], unique=False)
        batch_op.create_index("ix_threat_indicators_reputation_tier", ["reputation_tier"], unique=False)

    op.create_table(
        "threat_intel_feed_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("feed_name", sa.String(length=100), nullable=False),
        sa.Column("source_url", sa.String(length=500), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="COMPLETED"),
        sa.Column("records_fetched", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_upserted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_threat_intel_feed_runs_organization_id", "threat_intel_feed_runs", ["organization_id"], unique=False)
    op.create_index("ix_threat_intel_feed_runs_is_demo", "threat_intel_feed_runs", ["is_demo"], unique=False)
    op.create_index("ix_threat_intel_feed_runs_feed_name", "threat_intel_feed_runs", ["feed_name"], unique=False)
    op.create_index("ix_threat_intel_feed_runs_started_at", "threat_intel_feed_runs", ["started_at"], unique=False)


def downgrade() -> None:
    op.drop_table("threat_intel_feed_runs")

    with op.batch_alter_table("threat_indicators", schema=None) as batch_op:
        batch_op.drop_index("ix_threat_indicators_reputation_tier")
        batch_op.drop_index("ix_threat_indicators_dedup_hash")
        batch_op.drop_column("hit_count")
        batch_op.drop_column("score_explanation")
        batch_op.drop_column("reputation_tier")
        batch_op.drop_column("dedup_hash")
