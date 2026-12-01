"""Phase 5 Milestone 5.4: M10 IncidentEvidence & ResponseExecution approval hardening

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-11-29 12:32:30.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e5f6a7b8c9d0"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "incident_evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("evidence_source", sa.String(length=128), nullable=False),
        sa.Column("storage_path", sa.String(length=512), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("file_size", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("preservation_status", sa.String(length=32), nullable=False, server_default="PRESERVED"),
        sa.Column("collector_user_id", sa.String(length=36), nullable=True),
        sa.Column("collector_email", sa.String(length=255), nullable=True),
        sa.Column("collected_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["collector_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_evidence_organization_id", "incident_evidence", ["organization_id"], unique=False)
    op.create_index("ix_incident_evidence_is_demo", "incident_evidence", ["is_demo"], unique=False)
    op.create_index("ix_incident_evidence_incident_id", "incident_evidence", ["incident_id"], unique=False)
    op.create_index("ix_incident_evidence_sha256_hash", "incident_evidence", ["sha256_hash"], unique=False)
    op.create_index("ix_incident_evidence_collected_at", "incident_evidence", ["collected_at"], unique=False)

    with op.batch_alter_table("response_executions", schema=None) as batch_op:
        batch_op.add_column(sa.Column("expires_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("approval_consumed", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("response_executions", schema=None) as batch_op:
        batch_op.drop_column("approval_consumed")
        batch_op.drop_column("expires_at")

    op.drop_table("incident_evidence")
