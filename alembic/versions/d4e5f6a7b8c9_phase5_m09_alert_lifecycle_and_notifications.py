"""Phase 5 Milestone 5.3: M09 AlertTransitionHistory & Notification delivery tracking

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-11-29 12:28:30.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d4e5f6a7b8c9"
down_revision: Union[str, Sequence[str], None] = "c3d4e5f6a7b8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "alert_transition_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("detection_result_id", sa.String(length=36), nullable=False),
        sa.Column("related_incident_id", sa.String(length=36), nullable=True),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("changed_by_email", sa.String(length=255), nullable=True),
        sa.Column("previous_state", sa.String(length=50), nullable=False),
        sa.Column("new_state", sa.String(length=50), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["changed_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["detection_result_id"], ["detection_results.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["related_incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_transition_history_organization_id", "alert_transition_history", ["organization_id"], unique=False)
    op.create_index("ix_alert_transition_history_is_demo", "alert_transition_history", ["is_demo"], unique=False)
    op.create_index("ix_alert_transition_history_detection_result_id", "alert_transition_history", ["detection_result_id"], unique=False)
    op.create_index("ix_alert_transition_history_related_incident_id", "alert_transition_history", ["related_incident_id"], unique=False)
    op.create_index("ix_alert_transition_history_timestamp", "alert_transition_history", ["timestamp"], unique=False)

    with op.batch_alter_table("notifications", schema=None) as batch_op:
        batch_op.add_column(sa.Column("delivery_status", sa.String(length=32), nullable=False, server_default="in_app_delivered"))
        batch_op.add_column(sa.Column("delivery_error", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("dedup_key", sa.String(length=128), nullable=True))
        batch_op.create_index("ix_notifications_dedup_key", ["dedup_key"], unique=False)

    with op.batch_alter_table("notification_preferences", schema=None) as batch_op:
        batch_op.add_column(sa.Column("recipient_email", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("suppression_window_seconds", sa.Integer(), nullable=False, server_default="300"))


def downgrade() -> None:
    with op.batch_alter_table("notification_preferences", schema=None) as batch_op:
        batch_op.drop_column("suppression_window_seconds")
        batch_op.drop_column("recipient_email")

    with op.batch_alter_table("notifications", schema=None) as batch_op:
        batch_op.drop_index("ix_notifications_dedup_key")
        batch_op.drop_column("dedup_key")
        batch_op.drop_column("delivery_error")
        batch_op.drop_column("delivery_status")

    op.drop_table("alert_transition_history")
