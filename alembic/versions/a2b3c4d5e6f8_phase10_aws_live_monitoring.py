"""phase10_aws_live_monitoring

Revision ID: a2b3c4d5e6f8
Revises: f6a7b8c9d0e1
Create Date: 2026-11-29 18:52:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "a2b3c4d5e6f8"
down_revision: Union[str, None] = "f6a7b8c9d0e1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _existing_columns(table_name: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return {col["name"] for col in inspector.get_columns(table_name)}


def upgrade() -> None:
    acc_cols = _existing_columns("aws_accounts")
    with op.batch_alter_table("aws_accounts") as batch_op:
        if "connection_status" not in acc_cols:
            batch_op.add_column(sa.Column("connection_status", sa.String(length=32), nullable=False, server_default="UNVERIFIED"))
        if "verified_arn" not in acc_cols:
            batch_op.add_column(sa.Column("verified_arn", sa.String(length=255), nullable=True))
        if "last_scan_status" not in acc_cols:
            batch_op.add_column(sa.Column("last_scan_status", sa.String(length=32), nullable=True))
        if "last_scan_error" not in acc_cols:
            batch_op.add_column(sa.Column("last_scan_error", sa.Text(), nullable=True))
        if "last_successful_scan_at" not in acc_cols:
            batch_op.add_column(sa.Column("last_successful_scan_at", sa.DateTime(), nullable=True))
        if "service_status_json" not in acc_cols:
            batch_op.add_column(sa.Column("service_status_json", sa.Text(), nullable=True))
        if "is_simulated" not in acc_cols:
            batch_op.add_column(sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.false()))
        if "is_demo" not in acc_cols:
            batch_op.add_column(sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()))

    res_cols = _existing_columns("aws_resources")
    with op.batch_alter_table("aws_resources") as batch_op:
        if "is_simulated" not in res_cols:
            batch_op.add_column(sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.false()))
        if "is_demo" not in res_cols:
            batch_op.add_column(sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    res_cols = _existing_columns("aws_resources")
    with op.batch_alter_table("aws_resources") as batch_op:
        if "is_demo" in res_cols:
            batch_op.drop_column("is_demo")
        if "is_simulated" in res_cols:
            batch_op.drop_column("is_simulated")

    acc_cols = _existing_columns("aws_accounts")
    with op.batch_alter_table("aws_accounts") as batch_op:
        for col in (
            "is_demo",
            "is_simulated",
            "service_status_json",
            "last_successful_scan_at",
            "last_scan_error",
            "last_scan_status",
            "verified_arn",
            "connection_status",
        ):
            if col in acc_cols:
                batch_op.drop_column(col)
